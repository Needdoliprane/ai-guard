//! Integration & schema tests for `AifmConfigV1::allowed_tenant_ids` (multi-tenant Mode 2
//! allowlist with strict per-tenant isolation and fail-closed defaults).

#![cfg(unix)]

use agentsandbox::{
    aifm::{
        AifmAllowedImageV1, AifmClock, AifmConfigV1, AifmMachineCredentialConfig, AifmMachineRole,
        AifmServerEgressPolicyV1, AifmService, AifmServiceRuntimeOptions,
        MISSION_OPERATION_REQUEST_V1, MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1,
        PERSISTENT_WORKSPACE_SCHEMA_V1, PersistentWorkspaceBackend,
        PersistentWorkspaceBackendError, PersistentWorkspaceRecordV1, WebEgressMediatorConfigV1,
        workspace_volume_name,
    },
    api::{GatewayState, gateway_router},
    audit::Store,
    guard_v1::kill_switch::{KillSwitchCoordinator, KillSwitchRecord, KillSwitchScope},
    policy::Policy,
    redaction::Redactor,
    runtime::kubernetes::{
        BackendFuture, DeleteJobOutcome, JobLaunchSpec, MissionResourceProfileV1,
        MissionRuntimeBackend, ObservedJob, ObservedJobPod, RuntimeClassObservation,
    },
};
use axum::http::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering},
    },
};
use tempfile::TempDir;
use tokio::{net::TcpListener, task::JoinHandle};
use uuid::Uuid;

const OP_A_TOKEN: &str = "at-aifm-operator-a-token-000000000000001";
const OP_B_TOKEN: &str = "at-aifm-operator-b-token-000000000000002";
const ADMIN_B_TOKEN: &str = "at-aifm-padmin-b-token-00000000000000003";
const MED_A_TOKEN: &str = "at-aifm-mediator-a-token-000000000000004";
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
const EXAMPLE_CONFIG_JSON: &str = include_str!("../docs/examples/aifm-config.example.json");

struct FixedClock(AtomicI64);
impl AifmClock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct MockMissionBackend {
    jobs: Mutex<HashMap<String, (ObservedJob, JobLaunchSpec)>>,
    deleted: Mutex<Vec<String>>,
}

impl MissionRuntimeBackend for MockMissionBackend {
    fn cluster_id(&self) -> &str {
        "at-cluster"
    }
    fn namespace(&self) -> &str {
        "ai-guard-at"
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
            cluster_id: "at-cluster".into(),
            namespace: "ai-guard-at".into(),
            job_name: spec.job_name.clone(),
            job_uid: format!("job-uid-{}", spec.job_name),
            resource_version: "1".into(),
            active: 1,
            succeeded: 0,
            failed: 0,
            terminal_reason: None,
        };
        jobs.insert(spec.job_name.clone(), (obs.clone(), spec.clone()));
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
        let has = self.jobs.lock().unwrap().contains_key(job_name);
        let pods = if has {
            vec![ObservedJobPod {
                pod_name: format!("{job_name}-pod0"),
                pod_uid: format!("pod-uid-{job_name}"),
                service_account: "unleash-worker".into(),
                image: IMAGE_REF.into(),
                phase: "Running".into(),
                oom_killed: false,
                evicted: false,
                exit_code: None,
                started_at: Some("2026-12-17T00:00:00Z".into()),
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

#[derive(Default)]
struct StubPwBackend;
impl PersistentWorkspaceBackend for StubPwBackend {
    fn start_workspace(
        &self,
        record: &PersistentWorkspaceRecordV1,
        _hmac_key: &[u8],
    ) -> Result<String, PersistentWorkspaceBackendError> {
        Ok(format!("http://127.0.0.1:19999/{}", record.workspace_id))
    }
    fn pause_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
    ) -> Result<(), PersistentWorkspaceBackendError> {
        Ok(())
    }
    fn checkpoint_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        out_path: &Path,
    ) -> Result<(String, u64), PersistentWorkspaceBackendError> {
        fs::write(out_path, b"ckpt").unwrap();
        Ok((
            format!("sha256:{}", hex::encode(Sha256::digest(b"ckpt"))),
            4,
        ))
    }
    fn kill_workspace(
        &self,
        _record: &PersistentWorkspaceRecordV1,
        remove_volume: bool,
    ) -> Result<bool, PersistentWorkspaceBackendError> {
        Ok(remove_volume)
    }
}

fn write_token(dir: &Path, name: &str, value: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, value).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn base_opts(tenant_id: Uuid, installation_id: Uuid) -> AifmServiceRuntimeOptions {
    AifmServiceRuntimeOptions {
        tenant_id,
        installation_id,
        max_active_missions: 8,
        policy_freshness_window_seconds: 30,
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
    }
}

struct Harness {
    _dir: TempDir,
    tenant_a: Uuid,
    tenant_b: Uuid,
    tenant_c: Uuid,
    installation_id: Uuid,
    policy_sha: String,
    base_url: String,
    client: reqwest::Client,
    aifm: Arc<AifmService>,
    kill_switch: Arc<KillSwitchCoordinator>,
    mission_backend: Arc<MockMissionBackend>,
    server: JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Harness {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();
        let tenant_c = Uuid::new_v4();
        let installation_id = Uuid::new_v4();
        let redactor = Redactor::new(vec![]);
        let store = Arc::new(
            Store::open_for_tenant(
                &dir.path().join("audit.sqlite"),
                &tenant_a.to_string(),
                redactor.clone(),
                10_000,
            )
            .unwrap(),
        );
        let policy: Policy = serde_json::from_str(POLICY_JSON).unwrap();
        let policy_sha = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(POLICY_JSON.as_bytes()))
        );
        let aifm_dir = dir.path().join("aifm-state");
        fs::create_dir_all(&aifm_dir).unwrap();
        fs::set_permissions(&aifm_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let creds = vec![
            AifmMachineCredentialConfig {
                credential_id: "op-a".into(),
                principal_id: Uuid::new_v4(),
                tenant_id: tenant_a,
                installation_id,
                role: AifmMachineRole::MissionOperator,
                token_file: write_token(dir.path(), "op-a.tok", OP_A_TOKEN),
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "op-b".into(),
                principal_id: Uuid::new_v4(),
                tenant_id: tenant_b,
                installation_id,
                role: AifmMachineRole::MissionOperator,
                token_file: write_token(dir.path(), "op-b.tok", OP_B_TOKEN),
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "padmin-b".into(),
                principal_id: Uuid::new_v4(),
                tenant_id: tenant_b,
                installation_id,
                role: AifmMachineRole::PolicyAdmin,
                token_file: write_token(dir.path(), "padmin-b.tok", ADMIN_B_TOKEN),
                mtls_allowed_identities: Vec::new(),
            },
            AifmMachineCredentialConfig {
                credential_id: "med-a".into(),
                principal_id: Uuid::new_v4(),
                tenant_id: tenant_a,
                installation_id,
                role: AifmMachineRole::EgressMediator,
                token_file: write_token(dir.path(), "med-a.tok", MED_A_TOKEN),
                mtls_allowed_identities: Vec::new(),
            },
        ];
        let mission_backend = Arc::new(MockMissionBackend::default());
        let (aifm, _, aifm_redactor) = AifmService::new_with_allowed_tenants(
            &aifm_dir,
            base_opts(tenant_a, installation_id),
            &[tenant_a, tenant_b],
            &creds,
            policy.clone(),
            POLICY_JSON.as_bytes(),
            mission_backend.clone(),
            Arc::new(FixedClock(AtomicI64::new(BASE_NOW))),
            &redactor,
        )
        .unwrap();
        let example: Value = serde_json::from_str(EXAMPLE_CONFIG_JSON).unwrap();
        let mut egress_policy: AifmServerEgressPolicyV1 =
            serde_json::from_value(example["egress_policy"].clone()).unwrap();
        egress_policy.web_egress_mediator = Some(WebEgressMediatorConfigV1 {
            proxy_url: "http://ai-guard-web-egress.ai-guard.svc.cluster.local:3128".into(),
            token_audience: "ai-guard-web-egress".into(),
        });
        aifm.attach_egress_policy(egress_policy).unwrap();
        aifm.attach_persistent_workspace_backend(Arc::new(StubPwBackend))
            .unwrap();
        aifm.attach_ui_proxy_origin("https://ws.ai-guard.local.invalid")
            .unwrap();

        let state = GatewayState::new(
            store,
            "runner-tok-at".into(),
            "viewer-tok-at".into(),
            policy,
            None,
            redactor,
        )
        .with_aifm(aifm.clone(), aifm_redactor)
        .unwrap();
        let kill_switch = Arc::clone(state.kill_switch());
        let router = gateway_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            _dir: dir,
            tenant_a,
            tenant_b,
            tenant_c,
            installation_id,
            policy_sha,
            base_url: format!("http://{addr}"),
            client: reqwest::Client::new(),
            aifm,
            kill_switch,
            mission_backend,
            server,
        }
    }

    fn url(&self, suffix: &str) -> String {
        format!(
            "{}/api/v1/installations/{}{suffix}",
            self.base_url, self.installation_id
        )
    }

    fn pw_body(&self, tenant_id: Option<Uuid>, owner: &str, dws_id: Option<Uuid>) -> Value {
        let mut obj = json!({
            "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
            "owner_principal_id": owner,
            "label": "atelier-test",
            "image_digest": IMAGE_DIGEST,
            "c14_relay_config": {
                "relay_url": "https://aifm-c12.local.invalid:8447",
                "model_profile_id": "default",
                "guardport_url": "https://guardport.local.invalid:8443"
            }
        });
        if let Some(tid) = tenant_id {
            obj["tenant_id"] = json!(tid);
        }
        if let Some(dws) = dws_id {
            obj["data_workspace_id"] = json!(dws);
        }
        obj
    }

    async fn post_pw(
        &self,
        token: &str,
        header_tenant: Option<Uuid>,
        body: Value,
    ) -> reqwest::Response {
        let mut req = self
            .client
            .post(self.url("/persistent-workspaces"))
            .bearer_auth(token)
            .json(&body);
        if let Some(t) = header_tenant {
            req = req.header("x-aiguard-tenant-id", t.to_string());
        }
        req.send().await.unwrap()
    }

    async fn start_pw(&self, token: &str, header_tenant: Option<Uuid>, ws_id: Uuid) -> StatusCode {
        let mut req = self
            .client
            .post(self.url(&format!("/persistent-workspaces/{ws_id}/start")))
            .bearer_auth(token);
        if let Some(t) = header_tenant {
            req = req.header("x-aiguard-tenant-id", t.to_string());
        }
        req.send().await.unwrap().status()
    }

    async fn issue_ticket(
        &self,
        token: &str,
        header_tenant: Option<Uuid>,
        ws_id: Uuid,
        owner: &str,
    ) -> (StatusCode, Value) {
        let mut req = self
            .client
            .post(self.url(&format!("/persistent-workspaces/{ws_id}/ui-ticket")))
            .bearer_auth(token)
            .json(&json!({
                "schema_version": PERSISTENT_WORKSPACE_SCHEMA_V1,
                "owner_principal_id": owner
            }));
        if let Some(t) = header_tenant {
            req = req.header("x-aiguard-tenant-id", t.to_string());
        }
        let resp = req.send().await.unwrap();
        let st = resp.status();
        let val = resp.json().await.unwrap_or(Value::Null);
        (st, val)
    }

    fn mission_body(
        &self,
        op_id: Uuid,
        mission_id: Uuid,
        attempt_id: Uuid,
        tenant_id: Uuid,
    ) -> Value {
        json!({
            "schema_version": MISSION_OPERATION_REQUEST_V1,
            "operation_id": op_id,
            "mission": {
                "mission_id": mission_id,
                "tenant_id": tenant_id,
                "project_id": Uuid::new_v4(),
                "run_id": Uuid::new_v4(),
                "attempt_id": attempt_id,
                "generation": 1,
                "workflow": "wf-test",
                "revision": 1,
                "installation_id": self.installation_id,
                "policy_digest": self.policy_sha,
                "image_digest": IMAGE_DIGEST,
                "expires_at": BASE_NOW + 600
            },
            "workflow_digest": WORKFLOW_SHA,
            "expected_policy_generation": 1,
            "profile": "worker-v2-web",
            "source_commit": SOURCE_COMMIT
        })
    }
}

#[test]
fn config_deserialization_and_validation_for_allowed_tenant_ids() {
    let base: Value = serde_json::from_str(EXAMPLE_CONFIG_JSON).unwrap();
    let primary: Uuid = serde_json::from_value(base["tenant_id"].clone()).unwrap();
    let inst: Uuid = serde_json::from_value(base["installation_id"].clone()).unwrap();
    let secondary = Uuid::new_v4();
    let foreign = Uuid::new_v4();

    // 1. Omitted -> backward-compatible empty allowlist.
    let cfg: AifmConfigV1 = serde_json::from_value(base.clone()).unwrap();
    assert!(cfg.allowed_tenant_ids.is_empty());
    cfg.validate().unwrap();

    // 2. Valid allowlist containing primary once + secondary + secondary credential.
    let mut valid = base.clone();
    valid["allowed_tenant_ids"] = json!([primary, secondary]);
    valid["credentials"].as_array_mut().unwrap().push(json!({
        "credential_id": "aifm-op-secondary",
        "principal_id": Uuid::new_v4(),
        "tenant_id": secondary,
        "installation_id": inst,
        "role": "mission_operator",
        "token_file": "/run/ai-guard/secrets/secondary.token"
    }));
    let cfg_valid: AifmConfigV1 = serde_json::from_value(valid.clone()).unwrap();
    cfg_valid.validate().unwrap();

    // 3. Credential outside {primary} U allowed_tenant_ids -> rejected.
    let mut bad_cred = valid.clone();
    bad_cred["credentials"].as_array_mut().unwrap()[3]["tenant_id"] = json!(foreign);
    assert!(
        serde_json::from_value::<AifmConfigV1>(bad_cred)
            .unwrap()
            .validate()
            .is_err()
    );

    // 4. Uuid::nil() -> rejected.
    let mut with_nil = base.clone();
    with_nil["allowed_tenant_ids"] = json!([Uuid::nil()]);
    assert!(
        serde_json::from_value::<AifmConfigV1>(with_nil)
            .unwrap()
            .validate()
            .is_err()
    );

    // 5. Duplicate within allowed_tenant_ids -> rejected.
    let mut with_dup = base.clone();
    with_dup["allowed_tenant_ids"] = json!([secondary, secondary]);
    assert!(
        serde_json::from_value::<AifmConfigV1>(with_dup)
            .unwrap()
            .validate()
            .is_err()
    );

    // 6. More than 64 entries -> rejected.
    let mut too_many = base.clone();
    let list: Vec<Uuid> = (0..65).map(|_| Uuid::new_v4()).collect();
    too_many["allowed_tenant_ids"] = json!(list);
    assert!(
        serde_json::from_value::<AifmConfigV1>(too_many)
            .unwrap()
            .validate()
            .is_err()
    );

    // 7. Unknown field -> rejected (deny_unknown_fields preserved).
    let mut unknown = base;
    unknown["unexpected_extra_field"] = json!(true);
    assert!(serde_json::from_value::<AifmConfigV1>(unknown).is_err());
}

#[test]
fn service_rejects_credential_outside_allowed_tenant_ids() {
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let aifm_dir = dir.path().join("state");
    fs::create_dir_all(&aifm_dir).unwrap();
    fs::set_permissions(&aifm_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let (ta, tb, tc, inst) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    let policy: Policy = serde_json::from_str(POLICY_JSON).unwrap();
    let bad_creds = vec![AifmMachineCredentialConfig {
        credential_id: "op-c".into(),
        principal_id: Uuid::new_v4(),
        tenant_id: tc,
        installation_id: inst,
        role: AifmMachineRole::MissionOperator,
        token_file: write_token(
            dir.path(),
            "c.tok",
            "at-aifm-operator-c-token-000000000000099",
        ),
        mtls_allowed_identities: Vec::new(),
    }];
    let res = AifmService::new_with_allowed_tenants(
        &aifm_dir,
        base_opts(ta, inst),
        &[tb],
        &bad_creds,
        policy,
        POLICY_JSON.as_bytes(),
        Arc::new(MockMissionBackend::default()),
        Arc::new(FixedClock(AtomicI64::new(BASE_NOW))),
        &Redactor::new(vec![]),
    );
    assert!(res.is_err());
}

#[tokio::test]
async fn persistent_workspaces_isolation_ui_proxy_and_kill_switch() {
    let h = Harness::start().await;
    let shared_dws = Uuid::new_v4();

    // Primary tenant (omitted tenant_id defaults to tenant_a).
    let resp_a = h
        .post_pw(
            OP_A_TOKEN,
            None,
            h.pw_body(None, "user-a", Some(shared_dws)),
        )
        .await;
    assert_eq!(resp_a.status(), StatusCode::CREATED);
    let rec_a: PersistentWorkspaceRecordV1 = resp_a.json().await.unwrap();
    assert_eq!(rec_a.tenant_id, h.tenant_a);
    assert_eq!(
        rec_a.volume_name,
        workspace_volume_name(h.tenant_a, rec_a.workspace_id)
    );

    // Allowed secondary tenant B via shared primary operator.
    let resp_b = h
        .post_pw(
            OP_A_TOKEN,
            None,
            h.pw_body(Some(h.tenant_b), "user-b", Some(shared_dws)),
        )
        .await;
    assert_eq!(resp_b.status(), StatusCode::CREATED);
    let rec_b: PersistentWorkspaceRecordV1 = resp_b.json().await.unwrap();
    assert_eq!(rec_b.tenant_id, h.tenant_b);
    assert_eq!(
        rec_b.volume_name,
        workspace_volume_name(h.tenant_b, rec_b.workspace_id)
    );

    // Unknown tenant C -> 403; mismatched header vs body -> 403.
    let resp_c = h
        .post_pw(
            OP_A_TOKEN,
            None,
            h.pw_body(Some(h.tenant_c), "user-c", None),
        )
        .await;
    assert_eq!(resp_c.status(), StatusCode::FORBIDDEN);
    let resp_mismatch = h
        .post_pw(
            OP_A_TOKEN,
            Some(h.tenant_a),
            h.pw_body(Some(h.tenant_b), "user-b", None),
        )
        .await;
    assert_eq!(resp_mismatch.status(), StatusCode::FORBIDDEN);

    // Listings are strictly partitioned (default = tenant_a).
    let list_a: Value = h
        .client
        .get(h.url("/persistent-workspaces"))
        .bearer_auth(OP_A_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_a["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        list_a["items"][0]["workspace_id"],
        json!(rec_a.workspace_id)
    );

    let list_b: Value = h
        .client
        .get(h.url("/persistent-workspaces"))
        .bearer_auth(OP_A_TOKEN)
        .header("x-aiguard-tenant-id", h.tenant_b.to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_b["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        list_b["items"][0]["workspace_id"],
        json!(rec_b.workspace_id)
    );

    let list_c = h
        .client
        .get(h.url("/persistent-workspaces"))
        .bearer_auth(OP_A_TOKEN)
        .header("x-aiguard-tenant-id", h.tenant_c.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(list_c.status(), StatusCode::FORBIDDEN);

    // Cross-tenant GET and DELETE are 404.
    assert_eq!(
        h.client
            .get(h.url(&format!("/persistent-workspaces/{}", rec_b.workspace_id)))
            .bearer_auth(OP_A_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/persistent-workspaces/{}", rec_a.workspace_id)))
            .bearer_auth(OP_A_TOKEN)
            .header("x-aiguard-tenant-id", h.tenant_b.to_string())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.client
            .delete(h.url(&format!("/persistent-workspaces/{}", rec_b.workspace_id)))
            .bearer_auth(OP_A_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Human helpers see and mutate only their own tenant.
    assert_eq!(
        h.aifm
            .list_persistent_workspaces_for_human(h.tenant_a, None)
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        h.aifm
            .list_persistent_workspaces_for_human(h.tenant_b, None)
            .unwrap()
            .items[0]
            .workspace_id,
        rec_b.workspace_id
    );
    assert!(
        h.aifm
            .list_persistent_workspaces_for_human(h.tenant_c, None)
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        h.aifm
            .pause_persistent_workspace_for_human(
                h.tenant_b,
                rec_a.workspace_id,
                "admin-b",
                None,
                "x",
                &|_, _| true,
            )
            .unwrap_err()
            .status_code(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.aifm
            .pause_persistent_workspace_for_human(
                h.tenant_c,
                rec_a.workspace_id,
                "admin-c",
                None,
                "x",
                &|_, _| true,
            )
            .unwrap_err()
            .status_code(),
        StatusCode::FORBIDDEN
    );

    // Start both workspaces & exchange UI tickets.
    assert_eq!(
        h.start_pw(OP_A_TOKEN, None, rec_a.workspace_id).await,
        StatusCode::OK
    );
    assert_eq!(
        h.start_pw(OP_A_TOKEN, Some(h.tenant_b), rec_b.workspace_id)
            .await,
        StatusCode::OK
    );
    let (st_ta, body_ta) = h
        .issue_ticket(OP_A_TOKEN, None, rec_a.workspace_id, "user-a")
        .await;
    assert_eq!(st_ta, StatusCode::CREATED);
    let (st_tb, body_tb) = h
        .issue_ticket(OP_A_TOKEN, Some(h.tenant_b), rec_b.workspace_id, "user-b")
        .await;
    assert_eq!(st_tb, StatusCode::CREATED);

    let (sess_a, ver_a) = h
        .aifm
        .exchange_persistent_workspace_ui_ticket(
            rec_a.workspace_id,
            body_ta["ticket"].as_str().unwrap(),
            &h.kill_switch,
        )
        .unwrap();
    assert_eq!(ver_a.tenant_id, h.tenant_a);
    let (sess_b, ver_b) = h
        .aifm
        .exchange_persistent_workspace_ui_ticket(
            rec_b.workspace_id,
            body_tb["ticket"].as_str().unwrap(),
            &h.kill_switch,
        )
        .unwrap();
    assert_eq!(ver_b.tenant_id, h.tenant_b);

    // Secondary workspace under B (no shared dws) to verify tenant-wide kill-switch broadcast.
    let resp_b2 = h
        .post_pw(
            OP_A_TOKEN,
            None,
            h.pw_body(Some(h.tenant_b), "user-b", None),
        )
        .await;
    assert_eq!(resp_b2.status(), StatusCode::CREATED);
    let rec_b2: PersistentWorkspaceRecordV1 = resp_b2.json().await.unwrap();
    assert_eq!(
        h.start_pw(OP_A_TOKEN, Some(h.tenant_b), rec_b2.workspace_id)
            .await,
        StatusCode::OK
    );
    let (_, body_tb2) = h
        .issue_ticket(OP_A_TOKEN, Some(h.tenant_b), rec_b2.workspace_id, "user-b")
        .await;
    let (_, body_tb2_pending) = h
        .issue_ticket(OP_A_TOKEN, Some(h.tenant_b), rec_b2.workspace_id, "user-b")
        .await;
    let (sess_b2, _) = h
        .aifm
        .exchange_persistent_workspace_ui_ticket(
            rec_b2.workspace_id,
            body_tb2["ticket"].as_str().unwrap(),
            &h.kill_switch,
        )
        .unwrap();

    // Data-workspace kill-switch scoped to tenant B must NOT touch tenant A's shared_dws workspace.
    let ks_dws_resp = h
        .client
        .post(h.url(&format!("/data-workspaces/{shared_dws}/kill-switch")))
        .bearer_auth(OP_A_TOKEN)
        .header("x-aiguard-tenant-id", h.tenant_b.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(ks_dws_resp.status(), StatusCode::OK);
    let ks_dws_body: Value = ks_dws_resp.json().await.unwrap();
    assert_eq!(ks_dws_body["tenant_id"], json!(h.tenant_b));
    assert_eq!(
        ks_dws_body["killed_persistent_workspace_ids"],
        json!([rec_b.workspace_id])
    );
    assert!(
        h.aifm
            .validate_persistent_workspace_ui_session(rec_b.workspace_id, &sess_b, &h.kill_switch)
            .is_err()
    );
    assert!(
        h.aifm
            .validate_persistent_workspace_ui_session(rec_a.workspace_id, &sess_a, &h.kill_switch)
            .is_ok()
    );

    // Tenant-B kill-switch callback must NOT broadcast Uuid::nil() or revoke tenant A.
    let mut ws_rev_rx = h.aifm.subscribe_workspace_ui_revocations();
    let _ = h.kill_switch.activate(KillSwitchRecord {
        revocation_id: "rev-tenant-b".into(),
        scope: KillSwitchScope::Tenant {
            tenant_id: h.tenant_b.to_string(),
        },
        reason: "tenant_b_suspended".into(),
        actor_id: "secops".into(),
        revoked_at_ms: BASE_NOW * 1_000,
    });
    let mut emitted = Vec::new();
    while let Ok((ws_id, _)) = ws_rev_rx.try_recv() {
        emitted.push(ws_id);
    }
    assert!(
        !emitted.contains(&Uuid::nil()),
        "must never broadcast wildcard Uuid::nil()"
    );
    assert!(
        !emitted.contains(&rec_a.workspace_id),
        "must not revoke tenant A workspace"
    );
    assert!(
        emitted.contains(&rec_b2.workspace_id),
        "must revoke tenant B workspace"
    );
    assert!(
        h.aifm
            .validate_persistent_workspace_ui_session(rec_b2.workspace_id, &sess_b2, &h.kill_switch)
            .is_err()
    );
    assert!(
        h.aifm
            .exchange_persistent_workspace_ui_ticket(
                rec_b2.workspace_id,
                body_tb2_pending["ticket"].as_str().unwrap(),
                &h.kill_switch,
            )
            .is_err()
    );
    // Tenant A remains completely alive (existing session + fresh ticket exchange + new workspace).
    assert!(
        h.aifm
            .validate_persistent_workspace_ui_session(rec_a.workspace_id, &sess_a, &h.kill_switch)
            .is_ok()
    );
    let (st_ta2, body_ta2) = h
        .issue_ticket(OP_A_TOKEN, None, rec_a.workspace_id, "user-a")
        .await;
    assert_eq!(st_ta2, StatusCode::CREATED);
    assert!(
        h.aifm
            .exchange_persistent_workspace_ui_ticket(
                rec_a.workspace_id,
                body_ta2["ticket"].as_str().unwrap(),
                &h.kill_switch,
            )
            .is_ok()
    );
    // New workspace creation under durably revoked tenant B is blocked while tenant A succeeds.
    h.aifm
        .kill_switch_revoke_all_active_for_tenant(h.tenant_b, "rev-b-durable", "secops", "offboard")
        .await
        .unwrap();
    assert_eq!(
        h.post_pw(
            OP_A_TOKEN,
            None,
            h.pw_body(Some(h.tenant_b), "user-b", None)
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        h.post_pw(OP_A_TOKEN, None, h.pw_body(None, "user-a", None))
            .await
            .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn primary_tenant_revocation_does_not_block_allowed_secondary_ui_proxy() {
    let h = Harness::start().await;
    let rec_b: PersistentWorkspaceRecordV1 = h
        .post_pw(
            OP_A_TOKEN,
            None,
            h.pw_body(Some(h.tenant_b), "user-b", None),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        h.start_pw(OP_A_TOKEN, Some(h.tenant_b), rec_b.workspace_id)
            .await,
        StatusCode::OK
    );
    let (_, body_tb) = h
        .issue_ticket(OP_A_TOKEN, Some(h.tenant_b), rec_b.workspace_id, "user-b")
        .await;

    // Revoke primary tenant A (both in-memory and durable).
    h.aifm
        .kill_switch_revoke_all_active_for_tenant(h.tenant_a, "rev-a-durable", "secops", "test")
        .await
        .unwrap();
    let _ = h.kill_switch.activate(KillSwitchRecord {
        revocation_id: "rev-a-live".into(),
        scope: KillSwitchScope::Tenant {
            tenant_id: h.tenant_a.to_string(),
        },
        reason: "test".into(),
        actor_id: "secops".into(),
        revoked_at_ms: BASE_NOW * 1_000,
    });

    // Tenant B ticket exchange & session validation MUST still succeed!
    let (sess_b, ver_b) = h
        .aifm
        .exchange_persistent_workspace_ui_ticket(
            rec_b.workspace_id,
            body_tb["ticket"].as_str().unwrap(),
            &h.kill_switch,
        )
        .unwrap();
    assert_eq!(ver_b.tenant_id, h.tenant_b);
    assert!(
        h.aifm
            .validate_persistent_workspace_ui_session(rec_b.workspace_id, &sess_b, &h.kill_switch)
            .is_ok()
    );
}

#[tokio::test]
async fn secondary_credential_isolation_and_primary_only_guards() {
    let h = Harness::start().await;
    let rec_a: PersistentWorkspaceRecordV1 = h
        .post_pw(OP_A_TOKEN, None, h.pw_body(None, "user-a", None))
        .await
        .json()
        .await
        .unwrap();

    // op-b omits tenant_id -> defaults strictly to tenant_b, never tenant_a.
    let resp_b = h
        .post_pw(OP_B_TOKEN, None, h.pw_body(None, "user-b", None))
        .await;
    assert_eq!(resp_b.status(), StatusCode::CREATED);
    let rec_b: PersistentWorkspaceRecordV1 = resp_b.json().await.unwrap();
    assert_eq!(rec_b.tenant_id, h.tenant_b);

    // op-b cannot target tenant_a via body or header, nor read rec_a.
    assert_eq!(
        h.post_pw(
            OP_B_TOKEN,
            None,
            h.pw_body(Some(h.tenant_a), "user-a", None)
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.post_pw(
            OP_B_TOKEN,
            Some(h.tenant_a),
            h.pw_body(None, "user-b", None)
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/persistent-workspaces/{}", rec_a.workspace_id)))
            .bearer_auth(OP_B_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Secondary-tenant policy_admin cannot write installation-wide policy revisions.
    assert_eq!(
        h.client
            .put(h.url("/policy-revisions/2"))
            .bearer_auth(ADMIN_B_TOKEN)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Submit mission for tenant A; verify tenant B cannot suspend tenant A's operation
    // (opaque cross-tenant 404 isolation), while tenant A cannot spoof tenant B via header (403).
    // AUD-P5-AIGUARD-009: Secondary tenant B CAN suspend its own operation cleanly.
    let op_a = Uuid::new_v4();
    assert_eq!(
        h.client
            .post(h.url("/mission-operations"))
            .bearer_auth(OP_A_TOKEN)
            .json(&h.mission_body(op_a, Uuid::new_v4(), Uuid::new_v4(), h.tenant_a))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );
    let suspend_body = json!({
        "schema_version": MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1,
        "request_id": Uuid::new_v4(),
        "expected_generation": 1,
        "approval_request_id": "apr-1",
        "approval_digest": WORKFLOW_SHA,
        "checkpoint_sha256": WORKFLOW_SHA,
        "checkpoint_generation": 1
    });
    assert_eq!(
        h.client
            .post(h.url(&format!("/mission-operations/{op_a}/suspend-for-approval")))
            .bearer_auth(OP_B_TOKEN)
            .json(&suspend_body)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    // Primary operator switching effective tenant to B sees opaque 404 for tenant A's operation.
    assert_eq!(
        h.client
            .post(h.url(&format!("/mission-operations/{op_a}/suspend-for-approval")))
            .bearer_auth(OP_A_TOKEN)
            .header("x-aiguard-tenant-id", h.tenant_b.to_string())
            .json(&suspend_body)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    // Secondary tenant B credential attempting to spoof tenant A via header MUST fail closed 403!
    assert_eq!(
        h.client
            .post(h.url(&format!("/mission-operations/{op_a}/suspend-for-approval")))
            .bearer_auth(OP_B_TOKEN)
            .header("x-aiguard-tenant-id", h.tenant_a.to_string())
            .json(&suspend_body)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // Secondary tenant B suspends its own mission operation cleanly (AUD-P5-AIGUARD-009).
    let op_b = Uuid::new_v4();
    assert_eq!(
        h.client
            .post(h.url("/mission-operations"))
            .bearer_auth(OP_B_TOKEN)
            .json(&h.mission_body(op_b, Uuid::new_v4(), Uuid::new_v4(), h.tenant_b))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );
    let suspend_body_b = json!({
        "schema_version": MISSION_SUSPEND_FOR_APPROVAL_REQUEST_V1,
        "request_id": Uuid::new_v4(),
        "expected_generation": 1,
        "approval_request_id": "apr-b-1",
        "approval_digest": WORKFLOW_SHA,
        "checkpoint_sha256": WORKFLOW_SHA,
        "checkpoint_generation": 1
    });
    let suspend_b_status = h
        .client
        .post(h.url(&format!("/mission-operations/{op_b}/suspend-for-approval")))
        .bearer_auth(OP_B_TOKEN)
        .json(&suspend_body_b)
        .send()
        .await
        .unwrap()
        .status();
    assert!(
        matches!(suspend_b_status, StatusCode::OK | StatusCode::ACCEPTED),
        "secondary tenant B must be able to suspend its own mission (got {suspend_b_status})"
    );
}

#[tokio::test]
async fn mission_operations_and_mediated_connect_isolation() {
    let h = Harness::start().await;
    let (op_a, mid_a, att_a) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (op_b, mid_b, att_b) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());

    let ra = h
        .client
        .post(h.url("/mission-operations"))
        .bearer_auth(OP_A_TOKEN)
        .json(&h.mission_body(op_a, mid_a, att_a, h.tenant_a))
        .send()
        .await
        .unwrap();
    assert_eq!(ra.status(), StatusCode::ACCEPTED);
    let obs_a: Value = ra.json().await.unwrap();
    let pod_a = obs_a["pod_uid"].as_str().unwrap().to_owned();

    let rb = h
        .client
        .post(h.url("/mission-operations"))
        .bearer_auth(OP_A_TOKEN)
        .json(&h.mission_body(op_b, mid_b, att_b, h.tenant_b))
        .send()
        .await
        .unwrap();
    assert_eq!(rb.status(), StatusCode::ACCEPTED);
    let obs_b: Value = rb.json().await.unwrap();
    assert_eq!(obs_b["tenant_id"], json!(h.tenant_b));
    assert_eq!(obs_b["identity"]["tenant_id"], json!(h.tenant_b));
    let job_b = obs_b["job_name"].as_str().unwrap().to_owned();
    let pod_b = obs_b["pod_uid"].as_str().unwrap().to_owned();
    assert_eq!(
        h.mission_backend
            .jobs
            .lock()
            .unwrap()
            .get(&job_b)
            .unwrap()
            .1
            .tenant_id,
        h.tenant_b
    );

    // Unknown tenant C rejected.
    assert_eq!(
        h.client
            .post(h.url("/mission-operations"))
            .bearer_auth(OP_A_TOKEN)
            .json(&h.mission_body(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), h.tenant_c))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Cross-tenant GET & list isolation.
    assert_eq!(
        h.client
            .get(h.url(&format!("/mission-operations/{op_b}")))
            .bearer_auth(OP_A_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.client
            .get(h.url(&format!("/mission-operations/{op_b}")))
            .bearer_auth(OP_A_TOKEN)
            .header("x-aiguard-tenant-id", h.tenant_b.to_string())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let list_a: Value = h
        .client
        .get(h.url("/mission-operations"))
        .bearer_auth(OP_A_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_a.as_array().unwrap().len(), 1);
    assert_eq!(list_a[0]["operation_id"], json!(op_a));

    // Issue browser egress permit strictly for tenant B.
    let permit_resp = h
        .client
        .post(h.url("/egress/browser-permits"))
        .bearer_auth(OP_A_TOKEN)
        .header("x-aiguard-tenant-id", h.tenant_b.to_string())
        .json(&json!({
            "mission_id": mid_b,
            "attempt_id": att_b,
            "host": "example.org",
            "port": 443,
            "ttl_seconds": 300
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(permit_resp.status(), StatusCode::CREATED);
    let permit_b: Value = permit_resp.json().await.unwrap();
    assert_eq!(permit_b["tenant_id"], json!(h.tenant_b));

    let permits_a: Value = h
        .client
        .get(h.url("/egress/browser-permits"))
        .bearer_auth(OP_A_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(permits_a["items"].as_array().unwrap().is_empty());

    // Shared egress_mediator derives tenant_b from pod_b without header, rejects tenant_a mismatch,
    // and never lets pod_a borrow tenant_b's permit.
    let med_b: Value = h
        .client
        .post(h.url("/egress/mediated-connect"))
        .bearer_auth(MED_A_TOKEN)
        .json(&json!({
            "pod_uid": pod_b,
            "target_url": "https://example.org/docs",
            "resolved_ips": ["93.184.216.34"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(med_b["allowed"], json!(true));

    assert_eq!(
        h.client
            .post(h.url("/egress/mediated-connect"))
            .bearer_auth(MED_A_TOKEN)
            .header("x-aiguard-tenant-id", h.tenant_a.to_string())
            .json(&json!({
                "pod_uid": pod_b,
                "target_url": "https://example.org/docs",
                "resolved_ips": ["93.184.216.34"]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    let med_a: Value = h
        .client
        .post(h.url("/egress/mediated-connect"))
        .bearer_auth(MED_A_TOKEN)
        .json(&json!({
            "pod_uid": pod_a,
            "target_url": "https://example.org/docs",
            "resolved_ips": ["93.184.216.34"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(med_a["allowed"], json!(false));

    // Tenant B mission revocation deletes ONLY job_b; job_a stays alive.
    let rep = h
        .aifm
        .kill_switch_revoke_all_active_for_tenant(h.tenant_b, "rev-m-b", "secops", "stop_b")
        .await
        .unwrap();
    assert!(rep.deleted_job_names.contains(&job_b));
    let job_a = obs_a["job_name"].as_str().unwrap().to_owned();
    assert!(!rep.deleted_job_names.contains(&job_a));
    assert!(h.mission_backend.jobs.lock().unwrap().contains_key(&job_a));
}
