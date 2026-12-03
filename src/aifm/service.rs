//! Core AIFM-023 control-plane orchestration service (Mode 2).
//!
//! Coordinates live policy attestation & CAS activations, durable mission
//! reservations, Kubernetes Job creation & lost-CREATE reconciliation,
//! ownerReference-verified Pod observation & replacement revocation, and
//! UID-preconditioned cleanup with quota release only after confirmed absence.
use crate::{
    aifm::{
        auth::{AifmAuthenticator, AifmMachineCredentialConfig, AifmMachineIdentity},
        model::{
            AifmErrorCodeV1, AifmErrorEnvelopeV1, MISSION_CANCEL_REQUEST_V1,
            MISSION_REMOVE_REQUEST_V1, MissionAdmissionViewV1, MissionMutationRequestV1,
            MissionObservationV1, MissionOperationRequestV1, MissionOperationStateV1,
            POLICY_OBSERVATION_V1, PolicyActivationObservationV1, PolicyActivationRequestV1,
            PolicyObservationV1, PolicyRevisionObservationV1, PutPolicyRevisionRequestV1,
            WorkloadIdentityV1, valid_sha256_prefixed,
        },
        store::{
            ActivatePolicyOutcome, AifmStore, AifmStoreError, MissionOperationRow,
            PutPolicyRevisionOutcome, ReconciledMissionUpdate, RecordMutationOutcome,
            ReserveMissionOutcome,
        },
    },
    control_fs,
    policy::{
        ActivePolicySnapshot, DEFAULT_POLICY_FRESHNESS_WINDOW_SECONDS, LivePolicyHandle,
        MAX_AIFM_POLICY_BYTES, Policy, canonical_policy_sha256,
    },
    redaction::Redactor,
    runtime::kubernetes::{
        DeleteJobOutcome, JobLaunchSpec, KubernetesAuthorityV1, KubernetesCredentials,
        KubernetesJobBackend, KubernetesJobError, MissionResourceProfileV1, MissionRuntimeBackend,
        ProjectedTokenSpec, deterministic_job_name, valid_immutable_image,
    },
};
use anyhow::{Context, Result, ensure};
use axum::http::StatusCode;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    io::Read as _,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;

pub const AIFM_CONFIG_SCHEMA_V1: &str = "ai-guard.aifm-config.v1";

pub trait AifmClock: Send + Sync {
    fn now_unix(&self) -> i64;
}

#[derive(Default)]
pub struct SystemClock;

impl AifmClock for SystemClock {
    fn now_unix(&self) -> i64 {
        chrono::Utc::now().timestamp()
    }
}

fn default_freshness_window() -> u64 {
    DEFAULT_POLICY_FRESHNESS_WINDOW_SECONDS
}

fn default_projected_token_expiration() -> u32 {
    600
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AifmAllowedImageV1 {
    pub image_digest: String,
    pub image_ref: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AifmKubernetesConfigV1 {
    pub cluster_id: String,
    pub authority: KubernetesAuthorityV1,
    pub ca_file: PathBuf,
    #[serde(default)]
    pub bearer_token_file: Option<PathBuf>,
    #[serde(default)]
    pub client_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub client_key_file: Option<PathBuf>,
    pub worker_service_account: String,
    pub workload_issuer: String,
    pub projected_token_audience: String,
    #[serde(default = "default_projected_token_expiration")]
    pub projected_token_expiration_seconds: u32,
    #[serde(default)]
    pub gvisor_runtime_class_name: Option<String>,
    #[serde(default)]
    pub gvisor_runtime_class_handler: Option<String>,
    pub allowed_images: Vec<AifmAllowedImageV1>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AifmConfigV1 {
    pub schema_version: String,
    pub tenant_id: Uuid,
    pub installation_id: Uuid,
    pub state_dir: PathBuf,
    pub max_active_missions: u32,
    #[serde(default = "default_freshness_window")]
    pub policy_freshness_window_seconds: u64,
    #[serde(default)]
    pub watched_policy_file: Option<PathBuf>,
    pub credentials: Vec<AifmMachineCredentialConfig>,
    pub kubernetes: AifmKubernetesConfigV1,
}

impl AifmConfigV1 {
    pub fn load_private_file(path: &Path) -> Result<Self> {
        let abs = control_fs::absolute_path(path).context("AIFM config path is invalid")?;
        let file = control_fs::PrivateFile::open(&abs, 256 * 1024)
            .context("AIFM config file must be a private 0600 regular file")?;
        let value = crate::json::decode_unique(file.bytes(), 32)
            .context("AIFM config JSON is invalid or has duplicate keys")?;
        let config: Self =
            serde_json::from_value(value).context("AIFM config schema validation failed")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == AIFM_CONFIG_SCHEMA_V1,
            "unsupported AIFM config schema_version"
        );
        ensure!(
            !self.tenant_id.is_nil() && !self.installation_id.is_nil(),
            "AIFM config requires non-nil tenant_id and installation_id"
        );
        ensure!(
            (1..=1000).contains(&self.max_active_missions),
            "max_active_missions must be between 1 and 1000"
        );
        ensure!(
            (1..=300).contains(&self.policy_freshness_window_seconds),
            "policy_freshness_window_seconds must be between 1 and 300"
        );
        ensure!(
            (600..=3600).contains(&self.kubernetes.projected_token_expiration_seconds),
            "projected_token_expiration_seconds must be between 600 and 3600"
        );
        ensure!(
            !self.kubernetes.worker_service_account.is_empty()
                && self.kubernetes.worker_service_account.len() <= 63,
            "invalid worker_service_account"
        );
        ensure!(
            !self.kubernetes.workload_issuer.is_empty()
                && self.kubernetes.workload_issuer.len() <= 512,
            "invalid workload_issuer"
        );
        ensure!(
            !self.kubernetes.projected_token_audience.is_empty()
                && self.kubernetes.projected_token_audience.len() <= 128,
            "invalid projected_token_audience"
        );
        ensure!(
            !self.kubernetes.allowed_images.is_empty()
                && self.kubernetes.allowed_images.len() <= 64,
            "allowed_images must contain 1..=64 entries"
        );
        for image in &self.kubernetes.allowed_images {
            ensure!(
                valid_sha256_prefixed(&image.image_digest)
                    && valid_immutable_image(&image.image_ref)
                    && image
                        .image_ref
                        .ends_with(&format!("@{}", image.image_digest)),
                "allowed image entry must pin an immutable @sha256 digest matching image_digest"
            );
        }
        self.kubernetes
            .authority
            .validate()
            .context("invalid Kubernetes authority in AIFM config")?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct AifmServiceError {
    pub code: AifmErrorCodeV1,
    pub correlation_id: Uuid,
}

impl AifmServiceError {
    pub fn new(code: AifmErrorCodeV1) -> Self {
        Self {
            code,
            correlation_id: Uuid::new_v4(),
        }
    }

    pub fn status_code(&self) -> StatusCode {
        self.code.status_code()
    }

    pub fn envelope(&self) -> AifmErrorEnvelopeV1 {
        AifmErrorEnvelopeV1::new(self.code, self.correlation_id)
    }
}

impl From<AifmStoreError> for AifmServiceError {
    fn from(value: AifmStoreError) -> Self {
        Self::new(value.error_code())
    }
}

pub struct AifmServiceRuntimeOptions {
    pub tenant_id: Uuid,
    pub installation_id: Uuid,
    pub max_active_missions: u32,
    pub policy_freshness_window_seconds: u64,
    pub watched_policy_file: Option<PathBuf>,
    pub worker_service_account: String,
    pub workload_issuer: String,
    pub projected_token_audience: String,
    pub projected_token_expiration_seconds: u32,
    pub gvisor_runtime_class_name: Option<String>,
    pub gvisor_runtime_class_handler: Option<String>,
    pub allowed_images: Vec<AifmAllowedImageV1>,
}

pub struct AifmService {
    tenant_id: Uuid,
    installation_id: Uuid,
    authenticator: AifmAuthenticator,
    store: AifmStore,
    policy_handle: Arc<LivePolicyHandle>,
    backend: Arc<dyn MissionRuntimeBackend>,
    clock: Arc<dyn AifmClock>,
    max_active_missions: u32,
    watched_policy_file: Option<PathBuf>,
    worker_service_account: String,
    workload_issuer: String,
    projected_token_audience: String,
    projected_token_expiration_seconds: u32,
    gvisor_runtime_class_name: Option<String>,
    gvisor_runtime_class_handler: Option<String>,
    allowed_images: HashMap<String, String>,
    auto_refresh_policy: AtomicBool,
}

impl fmt::Debug for AifmService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AifmService")
            .field("tenant_id", &self.tenant_id)
            .field("installation_id", &self.installation_id)
            .field("max_active_missions", &self.max_active_missions)
            .finish_non_exhaustive()
    }
}

impl AifmService {
    pub fn open_from_config(
        config_path: &Path,
        initial_policy: Policy,
        initial_policy_bytes: &[u8],
        default_policy_file: Option<PathBuf>,
        base_redactor: &Redactor,
    ) -> Result<(Arc<Self>, Arc<LivePolicyHandle>, Redactor)> {
        let config = AifmConfigV1::load_private_file(config_path)?;
        let credentials = load_kubernetes_credentials(&config.kubernetes)?;
        let backend = KubernetesJobBackend::connect(
            config.kubernetes.cluster_id.clone(),
            config.kubernetes.authority.clone(),
            credentials,
        )
        .context("connect KubernetesJobBackend from AIFM config")?;
        let watched_policy_file = config.watched_policy_file.clone().or(default_policy_file);
        let options = AifmServiceRuntimeOptions {
            tenant_id: config.tenant_id,
            installation_id: config.installation_id,
            max_active_missions: config.max_active_missions,
            policy_freshness_window_seconds: config.policy_freshness_window_seconds,
            watched_policy_file,
            worker_service_account: config.kubernetes.worker_service_account.clone(),
            workload_issuer: config.kubernetes.workload_issuer.clone(),
            projected_token_audience: config.kubernetes.projected_token_audience.clone(),
            projected_token_expiration_seconds: config
                .kubernetes
                .projected_token_expiration_seconds,
            gvisor_runtime_class_name: config.kubernetes.gvisor_runtime_class_name.clone(),
            gvisor_runtime_class_handler: config.kubernetes.gvisor_runtime_class_handler.clone(),
            allowed_images: config.kubernetes.allowed_images.clone(),
        };
        Self::new(
            &config.state_dir,
            options,
            &config.credentials,
            initial_policy,
            initial_policy_bytes,
            Arc::new(backend),
            Arc::new(SystemClock),
            base_redactor,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state_dir: &Path,
        options: AifmServiceRuntimeOptions,
        credentials: &[AifmMachineCredentialConfig],
        initial_policy: Policy,
        initial_policy_bytes: &[u8],
        backend: Arc<dyn MissionRuntimeBackend>,
        clock: Arc<dyn AifmClock>,
        base_redactor: &Redactor,
    ) -> Result<(Arc<Self>, Arc<LivePolicyHandle>, Redactor)> {
        ensure!(
            !options.tenant_id.is_nil() && !options.installation_id.is_nil(),
            "AIFM service requires non-nil tenant_id and installation_id"
        );
        ensure!(
            (1..=1000).contains(&options.max_active_missions),
            "max_active_missions out of range"
        );
        ensure!(
            !options.allowed_images.is_empty(),
            "at least one allowed immutable image is required"
        );
        let mut allowed_images = HashMap::with_capacity(options.allowed_images.len());
        for entry in options.allowed_images {
            ensure!(
                valid_sha256_prefixed(&entry.image_digest)
                    && valid_immutable_image(&entry.image_ref)
                    && entry
                        .image_ref
                        .ends_with(&format!("@{}", entry.image_digest)),
                "allowed image digest/ref mismatch"
            );
            allowed_images.insert(entry.image_digest, entry.image_ref);
        }

        let authenticator = AifmAuthenticator::from_configs(credentials)?;
        let redactor = authenticator.extend_redactor(base_redactor);

        let parsed_initial: Policy = serde_json::from_slice(initial_policy_bytes)
            .context("initial policy bytes must deserialize into Policy")?;
        ensure!(
            parsed_initial == initial_policy,
            "initial policy struct differs from initial policy bytes"
        );
        let initial_sha = canonical_policy_sha256(initial_policy_bytes);
        let initial_json = std::str::from_utf8(initial_policy_bytes)
            .context("initial policy bytes must be valid UTF-8")?;
        let initial_source = if options.watched_policy_file.is_some() {
            "file"
        } else {
            "bootstrap"
        };
        let now = clock.now_unix();

        let store = AifmStore::open(
            state_dir,
            options.installation_id,
            options.tenant_id,
            initial_json,
            &initial_sha,
            initial_source,
            now,
            redactor.clone(),
        )?;

        // Reconcile durable active policy on startup/restart so the live policy
        // handle always starts at the persisted generation and revision.
        let active_meta = store
            .active_policy_meta()
            .context("load durable active policy on AIFM startup")?;
        let active_policy: Policy = serde_json::from_str(&active_meta.content_json)
            .context("parse durable active policy JSON on AIFM startup")?;
        let snapshot = ActivePolicySnapshot {
            policy: active_policy,
            revision: active_meta.revision.to_string(),
            generation: active_meta.generation,
            content_sha256: active_meta.content_sha256,
            activated_at: active_meta.activated_at,
            observed_at: now,
            instance_id: Uuid::new_v4(),
            installation_id: Some(options.installation_id),
        };
        let policy_handle =
            LivePolicyHandle::new_managed(snapshot, options.policy_freshness_window_seconds);

        let service = Arc::new(Self {
            tenant_id: options.tenant_id,
            installation_id: options.installation_id,
            authenticator,
            store,
            policy_handle: Arc::clone(&policy_handle),
            backend,
            clock,
            max_active_missions: options.max_active_missions,
            watched_policy_file: options.watched_policy_file,
            worker_service_account: options.worker_service_account,
            workload_issuer: options.workload_issuer,
            projected_token_audience: options.projected_token_audience,
            projected_token_expiration_seconds: options.projected_token_expiration_seconds,
            gvisor_runtime_class_name: options.gvisor_runtime_class_name,
            gvisor_runtime_class_handler: options.gvisor_runtime_class_handler,
            allowed_images,
            auto_refresh_policy: AtomicBool::new(true),
        });

        Ok((service, policy_handle, redactor))
    }

    pub fn authenticator(&self) -> &AifmAuthenticator {
        &self.authenticator
    }

    pub fn policy_handle(&self) -> &Arc<LivePolicyHandle> {
        &self.policy_handle
    }

    pub fn store(&self) -> &AifmStore {
        &self.store
    }

    pub fn set_auto_refresh_policy(&self, enabled: bool) {
        self.auto_refresh_policy.store(enabled, Ordering::Release);
    }

    pub fn verify_installation_scope(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
    ) -> std::result::Result<(), AifmServiceError> {
        if identity.installation_id != path_installation_id
            || path_installation_id != self.installation_id
            || identity.tenant_id != self.tenant_id
        {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        Ok(())
    }

    pub fn evaluate_policy_state(
        &self,
        now_unix: i64,
    ) -> std::result::Result<PolicyObservationV1, AifmServiceError> {
        let durable = self.store.active_policy_meta()?;
        let mut live = self.policy_handle.load_full();
        let replica_mismatch =
            live.generation != durable.generation || live.content_sha256 != durable.content_sha256;
        let disk_drift = if durable.source == "file" {
            match &self.watched_policy_file {
                Some(path) => match read_bounded_policy_file(path) {
                    Ok(bytes) => canonical_policy_sha256(&bytes) != live.content_sha256,
                    Err(_) => true,
                },
                None => false,
            }
        } else {
            false
        };
        let replica_divergent = replica_mismatch || disk_drift;
        if !replica_divergent && self.auto_refresh_policy.load(Ordering::Acquire) {
            live = self.policy_handle.observe(now_unix);
        }
        let fresh = live.observed_at <= now_unix
            && now_unix.saturating_sub(live.observed_at) as u64
                <= self.policy_handle.freshness_window_seconds();
        let revision = live.revision.parse::<u64>().unwrap_or(durable.revision);
        Ok(PolicyObservationV1 {
            schema_version: POLICY_OBSERVATION_V1.into(),
            installation_id: self.installation_id,
            revision,
            content_sha256: live.content_sha256.clone(),
            policy_generation: live.generation,
            observed_at: live.observed_at,
            instance_id: live.instance_id,
            freshness_window_seconds: self.policy_handle.freshness_window_seconds(),
            fresh,
            replica_divergent,
        })
    }

    pub fn observe_policy(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
    ) -> std::result::Result<PolicyObservationV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_observe_policy() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        self.evaluate_policy_state(self.clock.now_unix())
    }

    pub fn put_policy_revision(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        path_revision: u64,
        req: PutPolicyRevisionRequestV1,
    ) -> std::result::Result<(StatusCode, PolicyRevisionObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_write_policy() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        req.validate(path_revision)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if req.administrator_id != identity.principal_id {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&req.content_base64)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if base64::engine::general_purpose::STANDARD.encode(&decoded) != req.content_base64 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        if canonical_policy_sha256(&decoded) != req.content_sha256 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let decoded_str = std::str::from_utf8(&decoded)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if let Err(reason) = Policy::parse_strict_aifm(&decoded) {
            let code = if reason.contains("privilege ceiling") {
                AifmErrorCodeV1::Forbidden
            } else {
                AifmErrorCodeV1::InvalidRequest
            };
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "policy.revision.refused",
                &json!({
                    "operation_id": req.operation_id,
                    "revision": req.revision,
                    "reason": reason,
                }),
                self.clock.now_unix(),
            );
            return Err(AifmServiceError::new(code));
        }

        let now = self.clock.now_unix();
        match self.store.put_policy_revision(
            self.installation_id,
            self.tenant_id,
            &identity.credential_id,
            &req,
            decoded_str,
            now,
        )? {
            PutPolicyRevisionOutcome::Created(obs) => Ok((StatusCode::CREATED, obs)),
            PutPolicyRevisionOutcome::Replayed(obs) => Ok((StatusCode::OK, obs)),
        }
    }

    pub fn get_policy_revision(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        path_revision: u64,
    ) -> std::result::Result<PolicyRevisionObservationV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_policy_admin() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if path_revision == 0 || path_revision > i64::MAX as u64 {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        self.store
            .get_policy_revision(self.installation_id, path_revision, self.clock.now_unix())?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))
    }

    pub fn activate_policy(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: PolicyActivationRequestV1,
    ) -> std::result::Result<(StatusCode, PolicyActivationObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_write_policy() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        req.validate()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if req.administrator_id != identity.principal_id {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        let now = self.clock.now_unix();
        let instance_id = self.policy_handle.load().instance_id;
        let (status, observation, policy_json) = match self.store.activate_policy(
            self.installation_id,
            self.tenant_id,
            &identity.credential_id,
            instance_id,
            &req,
            now,
        )? {
            ActivatePolicyOutcome::Activated {
                observation,
                policy_json,
            } => (StatusCode::OK, observation, policy_json),
            ActivatePolicyOutcome::Replayed {
                observation,
                policy_json,
            } => (StatusCode::OK, observation, policy_json),
        };

        let parsed_policy = Policy::parse_strict_aifm(policy_json.as_bytes())
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;
        self.policy_handle.swap_active(
            parsed_policy,
            observation.revision.to_string(),
            observation.policy_generation,
            observation.content_sha256.clone(),
            observation.activated_at,
            now,
            Some(self.installation_id),
        );
        Ok((status, observation))
    }

    pub fn get_policy_activation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
    ) -> std::result::Result<PolicyActivationObservationV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_policy_admin() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if operation_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        self.store
            .get_policy_activation(self.installation_id, operation_id, self.clock.now_unix())?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))
    }

    pub async fn submit_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        req: MissionOperationRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        req.validate()
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        if req.mission.tenant_id != identity.tenant_id
            || req.mission.installation_id != identity.installation_id
        {
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "mission.refused.scope_mismatch",
                &json!({
                    "operation_id": req.operation_id,
                    "mission_id": req.mission.mission_id,
                }),
                self.clock.now_unix(),
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        let request_sha256 = canonical_json_sha256(&req)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;

        // Idempotent replay check before preflight so a lost CREATE response
        // reconciles the already-created Job without creating a second Job.
        if let Some(existing) =
            self.store
                .get_operation(self.installation_id, self.tenant_id, req.operation_id)?
        {
            if existing.request_sha256 != request_sha256 {
                return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
            }
            let reconciled = self
                .reconcile_operation_row(existing, &identity.credential_id)
                .await?;
            return Ok((StatusCode::OK, reconciled));
        }

        let now = self.clock.now_unix();
        if now >= req.mission.expires_at {
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "mission.refused.expired",
                &json!({
                    "operation_id": req.operation_id,
                    "mission_id": req.mission.mission_id,
                    "expires_at": req.mission.expires_at,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        let Some(profile) = MissionResourceProfileV1::from_profile_name(&req.profile) else {
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "mission.refused.unknown_profile",
                &json!({
                    "operation_id": req.operation_id,
                    "profile": req.profile,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        };

        let Some(image_ref) = self.allowed_images.get(&req.mission.image_digest).cloned() else {
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "mission.refused.unapproved_image",
                &json!({
                    "operation_id": req.operation_id,
                    "image_digest": req.mission.image_digest,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        };

        let policy_obs = self.evaluate_policy_state(now)?;
        if policy_obs.replica_divergent || !policy_obs.fresh {
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "mission.refused.policy_divergent",
                &json!({
                    "operation_id": req.operation_id,
                    "fresh": policy_obs.fresh,
                    "replica_divergent": policy_obs.replica_divergent,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::PolicyDivergent));
        }
        if policy_obs.policy_generation != req.expected_policy_generation
            || policy_obs.content_sha256 != req.mission.policy_digest
        {
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "mission.refused.policy_mismatch",
                &json!({
                    "operation_id": req.operation_id,
                    "expected_policy_generation": req.expected_policy_generation,
                    "active_policy_generation": policy_obs.policy_generation,
                }),
                now,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
        }

        // Verify sandbox qualification (RuntimeClass gVisor for J05) BEFORE reserving/launching.
        let verified_rc = self
            .backend
            .check_sandbox_qualified(
                profile,
                self.gvisor_runtime_class_name.as_deref(),
                self.gvisor_runtime_class_handler.as_deref(),
            )
            .await
            .map_err(|error| {
                let code = match error {
                    KubernetesJobError::SandboxNotQualified(_) => {
                        let _ = self.store.record_refusal(
                            self.installation_id,
                            self.tenant_id,
                            &identity.credential_id,
                            "mission.refused.sandbox_not_qualified",
                            &json!({
                                "operation_id": req.operation_id,
                                "profile": req.profile,
                            }),
                            self.clock.now_unix(),
                        );
                        AifmErrorCodeV1::SandboxNotQualified
                    }
                    _ => AifmErrorCodeV1::ServiceUnavailable,
                };
                AifmServiceError::new(code)
            })?;

        // Re-check expiry after async RuntimeClass verification.
        let now_after_rc = self.clock.now_unix();
        if now_after_rc >= req.mission.expires_at {
            let _ = self.store.record_refusal(
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                "mission.refused.expired_after_preflight",
                &json!({ "operation_id": req.operation_id }),
                now_after_rc,
            );
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }

        let job_name = deterministic_job_name(
            req.mission.mission_id,
            req.mission.attempt_id,
            req.mission.generation,
        );

        // Persist durable intention and enforce tenant/installation quota BEFORE K8s CREATE.
        let reserved = match self.store.reserve_mission_operation(
            self.installation_id,
            self.tenant_id,
            &identity.credential_id,
            &req,
            &request_sha256,
            policy_obs.policy_generation,
            self.backend.cluster_id(),
            self.backend.namespace(),
            &job_name,
            self.max_active_missions,
            now_after_rc,
        )? {
            ReserveMissionOutcome::Existing(existing) => {
                let reconciled = self
                    .reconcile_operation_row(existing, &identity.credential_id)
                    .await?;
                return Ok((StatusCode::OK, reconciled));
            }
            ReserveMissionOutcome::Reserved(row) => row,
        };

        let spec = JobLaunchSpec {
            cluster_id: self.backend.cluster_id().to_owned(),
            namespace: self.backend.namespace().to_owned(),
            job_name: job_name.clone(),
            mission_id: req.mission.mission_id,
            attempt_id: req.mission.attempt_id,
            operation_id: req.operation_id,
            generation: req.mission.generation,
            installation_id: self.installation_id,
            tenant_id: self.tenant_id,
            image: image_ref,
            service_account_name: self.worker_service_account.clone(),
            profile,
            runtime_class_name: verified_rc.as_ref().map(|rc| rc.name.clone()),
            runtime_class_handler: verified_rc.as_ref().map(|rc| rc.handler.clone()),
            projected_token: Some(ProjectedTokenSpec {
                volume_name: "identite-aifm".into(),
                mount_path: "/run/aifm/identity".into(),
                path: "token".into(),
                audience: self.projected_token_audience.clone(),
                expiration_seconds: self.projected_token_expiration_seconds,
            }),
            active_deadline_seconds: profile.active_deadline_seconds(),
        };

        match self.backend.create_job(&spec).await {
            Ok(observed_job) => {
                let with_job = self.store.record_job_created(
                    reserved.operation_id,
                    self.installation_id,
                    self.tenant_id,
                    &identity.credential_id,
                    &observed_job.job_uid,
                    &observed_job.resource_version,
                    self.clock.now_unix(),
                )?;
                let reconciled = self
                    .reconcile_operation_row(with_job, &identity.credential_id)
                    .await?;
                Ok((StatusCode::ACCEPTED, reconciled))
            }
            Err(KubernetesJobError::AlreadyExists) => {
                let reconciled = self
                    .reconcile_operation_row(reserved, &identity.credential_id)
                    .await?;
                Ok((StatusCode::ACCEPTED, reconciled))
            }
            Err(KubernetesJobError::SandboxNotQualified(_)) => {
                Err(AifmServiceError::new(AifmErrorCodeV1::SandboxNotQualified))
            }
            Err(_) => {
                // Lost CREATE response or transport timeout: intention remains
                // durably recorded with job_uid=None so replay/GET reconciles by
                // deterministic job_name without ever creating a duplicate Job.
                Err(AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))
            }
        }
    }

    pub async fn get_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
    ) -> std::result::Result<MissionObservationV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if operation_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let row = self
            .store
            .get_operation(self.installation_id, self.tenant_id, operation_id)?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        self.reconcile_operation_row(row, &identity.credential_id)
            .await
    }

    pub async fn observe_mission_admission(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        mission_id: Uuid,
    ) -> std::result::Result<MissionAdmissionViewV1, AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_read_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if mission_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        let row = self
            .store
            .get_operation_by_mission(self.installation_id, self.tenant_id, mission_id)?
            .ok_or_else(|| AifmServiceError::new(AifmErrorCodeV1::NotFound))?;
        let mut obs = self
            .reconcile_operation_row(row, &identity.credential_id)
            .await?;
        // Re-check expiry after async K8s observation so an expired mission is
        // never returned as accepted.
        let now = self.clock.now_unix();
        if now >= obs.mission.expires_at {
            obs.accepted = false;
            if obs.revocation_reason.is_none() {
                obs.revocation_reason = Some("mission_expired".into());
                obs.revoked_at = Some(now);
            }
        }
        Ok(MissionAdmissionViewV1::from(obs))
    }

    pub async fn cancel_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
        req: MissionMutationRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.mutate_mission_operation(
            identity,
            path_installation_id,
            operation_id,
            "cancel",
            MISSION_CANCEL_REQUEST_V1,
            req,
        )
        .await
    }

    pub async fn remove_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
        req: MissionMutationRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.mutate_mission_operation(
            identity,
            path_installation_id,
            operation_id,
            "remove",
            MISSION_REMOVE_REQUEST_V1,
            req,
        )
        .await
    }

    async fn mutate_mission_operation(
        &self,
        identity: &AifmMachineIdentity,
        path_installation_id: Uuid,
        operation_id: Uuid,
        action: &str,
        expected_schema: &str,
        req: MissionMutationRequestV1,
    ) -> std::result::Result<(StatusCode, MissionObservationV1), AifmServiceError> {
        self.verify_installation_scope(identity, path_installation_id)?;
        if !identity.role.can_operate_mission() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::Forbidden));
        }
        if operation_id.is_nil() {
            return Err(AifmServiceError::new(AifmErrorCodeV1::InvalidRequest));
        }
        req.validate(expected_schema, operation_id)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;
        let request_sha256 = canonical_json_sha256(&req)
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::InvalidRequest))?;

        let now = self.clock.now_unix();
        let (replayed, mut row) = match self.store.record_mission_mutation(
            self.installation_id,
            self.tenant_id,
            &identity.credential_id,
            operation_id,
            action,
            &req,
            &request_sha256,
            now,
        )? {
            RecordMutationOutcome::Recorded(row) => (false, row),
            RecordMutationOutcome::Replayed(row) => (true, row),
        };

        // If job_uid was still unrecorded (lost CREATE response), look it up first.
        if row.job_uid.is_none()
            && let Ok(Some(job)) = self.backend.get_job(&row.job_name).await
        {
            row = self.store.record_job_created(
                row.operation_id,
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                &job.job_uid,
                &job.resource_version,
                self.clock.now_unix(),
            )?;
        }

        if let Some(job_uid) = row.job_uid.as_deref() {
            match self
                .backend
                .delete_job_with_uid(&row.job_name, job_uid)
                .await
            {
                Ok(DeleteJobOutcome::Deleted | DeleteJobOutcome::AlreadyAbsent) => {
                    self.store.mark_delete_accepted(
                        operation_id,
                        self.installation_id,
                        self.tenant_id,
                        &identity.credential_id,
                        self.clock.now_unix(),
                    )?;
                }
                Ok(DeleteJobOutcome::PreconditionConflict) => {
                    let _ = self.store.record_refusal(
                        self.installation_id,
                        self.tenant_id,
                        &identity.credential_id,
                        "mission.delete.uid_conflict",
                        &json!({
                            "operation_id": operation_id,
                            "job_name": row.job_name,
                            "expected_job_uid": job_uid,
                        }),
                        self.clock.now_unix(),
                    );
                    return Err(AifmServiceError::new(AifmErrorCodeV1::Conflict));
                }
                Err(_) => {
                    return Err(AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable));
                }
            }
        } else {
            // No Job exists in K8s at all, so delete precondition is trivially satisfied.
            self.store.mark_delete_accepted(
                operation_id,
                self.installation_id,
                self.tenant_id,
                &identity.credential_id,
                self.clock.now_unix(),
            )?;
        }

        // Return accepted mutation acknowledgement; caller reads GET
        // /mission-operations/{operation_id} to observe confirmed terminal and
        // resource absence (consistent with GuardClient._operation_result).
        let mut obs = row.to_observation(self.clock.now_unix());
        obs.state = MissionOperationStateV1::Accepted;
        obs.accepted = false;
        let status = if replayed {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        };
        Ok((status, obs))
    }

    pub async fn reconcile_operation_row(
        &self,
        mut row: MissionOperationRow,
        actor_id: &str,
    ) -> std::result::Result<MissionObservationV1, AifmServiceError> {
        if row.state == MissionOperationStateV1::Removed && row.cleanup_confirmed {
            return Ok(row.to_observation(self.clock.now_unix()));
        }

        // Step 1: Reconcile missing job_uid after lost CREATE response.
        let observed_job = self
            .backend
            .get_job(&row.job_name)
            .await
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;

        if row.job_uid.is_none()
            && let Some(job) = &observed_job
        {
            row = self.store.record_job_created(
                row.operation_id,
                self.installation_id,
                self.tenant_id,
                actor_id,
                &job.job_uid,
                &job.resource_version,
                self.clock.now_unix(),
            )?;
        }

        let now = self.clock.now_unix();
        let Some(job_uid) = row.job_uid.clone() else {
            // No Job exists in K8s.
            if row.remove_requested && row.delete_accepted {
                let updated = self
                    .store
                    .apply_reconciled_observation(ReconciledMissionUpdate {
                        operation_id: row.operation_id,
                        installation_id: self.installation_id,
                        tenant_id: self.tenant_id,
                        actor_id: actor_id.to_owned(),
                        now_unix: now,
                        state: MissionOperationStateV1::Removed,
                        accepted: false,
                        job_uid: None,
                        job_resource_version: None,
                        pod_name: None,
                        pod_uid: None,
                        pod_replacement_detected: row.pod_replacement_detected,
                        identity: None,
                        terminal: true,
                        terminal_reason: row
                            .terminal_reason
                            .clone()
                            .or_else(|| Some("removed_before_create".into())),
                        resources_absent: true,
                        cleanup_confirmed: true,
                        revocation_reason: row
                            .revocation_reason
                            .clone()
                            .or_else(|| Some("removed_by_operator".into())),
                        revoked_at: row.revoked_at.or(Some(now)),
                        quota_held: false,
                        audit_kind: Some("mission.removed".into()),
                        audit_payload: json!({
                            "operation_id": row.operation_id,
                            "mission_id": row.mission_id,
                            "resources_absent": true,
                        }),
                    })?;
                return Ok(updated.to_observation(now));
            }
            if row.cancel_requested {
                let updated = self
                    .store
                    .apply_reconciled_observation(ReconciledMissionUpdate {
                        operation_id: row.operation_id,
                        installation_id: self.installation_id,
                        tenant_id: self.tenant_id,
                        actor_id: actor_id.to_owned(),
                        now_unix: now,
                        state: MissionOperationStateV1::Cancelled,
                        accepted: false,
                        job_uid: None,
                        job_resource_version: None,
                        pod_name: None,
                        pod_uid: None,
                        pod_replacement_detected: row.pod_replacement_detected,
                        identity: None,
                        terminal: true,
                        terminal_reason: Some("cancelled_before_start".into()),
                        resources_absent: true,
                        cleanup_confirmed: false,
                        revocation_reason: row
                            .revocation_reason
                            .clone()
                            .or_else(|| Some("cancelled_by_operator".into())),
                        revoked_at: row.revoked_at.or(Some(now)),
                        quota_held: true,
                        audit_kind: Some("mission.cancelled".into()),
                        audit_payload: json!({
                            "operation_id": row.operation_id,
                            "mission_id": row.mission_id,
                        }),
                    })?;
                return Ok(updated.to_observation(now));
            }
            return Ok(row.to_observation(now));
        };

        // Step 2: Observe Pods strictly filtered by controller ownerReferences matching job_uid.
        let pods = self
            .backend
            .observe_job_pods(&row.job_name, &job_uid)
            .await
            .map_err(|_| AifmServiceError::new(AifmErrorCodeV1::ServiceUnavailable))?;

        let now = self.clock.now_unix();
        let exact_job = observed_job.filter(|j| j.job_uid == job_uid);
        let job_uid_absent = exact_job.is_none();
        let job_rv = exact_job
            .as_ref()
            .map(|j| j.resource_version.clone())
            .or_else(|| row.job_resource_version.clone());

        // Confirmed absence after accepted UID-preconditioned remove -> release quota ONLY now!
        if row.remove_requested && row.delete_accepted && job_uid_absent && pods.is_empty() {
            let updated = self
                .store
                .apply_reconciled_observation(ReconciledMissionUpdate {
                    operation_id: row.operation_id,
                    installation_id: self.installation_id,
                    tenant_id: self.tenant_id,
                    actor_id: actor_id.to_owned(),
                    now_unix: now,
                    state: MissionOperationStateV1::Removed,
                    accepted: false,
                    job_uid: Some(job_uid.clone()),
                    job_resource_version: job_rv,
                    pod_name: row.pod_name.clone(),
                    pod_uid: row.pod_uid.clone(),
                    pod_replacement_detected: row.pod_replacement_detected,
                    identity: row.identity.clone(),
                    terminal: true,
                    terminal_reason: row
                        .terminal_reason
                        .clone()
                        .or_else(|| Some("removed".into())),
                    resources_absent: true,
                    cleanup_confirmed: true,
                    revocation_reason: row
                        .revocation_reason
                        .clone()
                        .or_else(|| Some("removed_by_operator".into())),
                    revoked_at: row.revoked_at.or(Some(now)),
                    quota_held: false,
                    audit_kind: Some("mission.removed".into()),
                    audit_payload: json!({
                        "operation_id": row.operation_id,
                        "mission_id": row.mission_id,
                        "job_uid": job_uid,
                        "resources_absent": true,
                        "cleanup_confirmed": true,
                    }),
                })?;
            return Ok(updated.to_observation(now));
        }

        // Evaluate Pod state, Pod replacement, and terminal classifications.
        let mut next_state = row.state;
        let mut next_accepted = row.accepted;
        let mut next_pod_name = row.pod_name.clone();
        let mut next_pod_uid = row.pod_uid.clone();
        let mut next_identity = row.identity.clone();
        let mut pod_replacement_detected = row.pod_replacement_detected;
        let mut terminal = row.terminal;
        let mut terminal_reason = row.terminal_reason.clone();
        let mut revocation_reason = row.revocation_reason.clone();
        let mut revoked_at = row.revoked_at;
        let mut audit_kind: Option<String> = None;
        let mut audit_payload = Value::Null;

        let expected_image = self
            .allowed_images
            .get(&row.request.mission.image_digest)
            .map(String::as_str);

        if pods.len() > 1
            || (pods.len() == 1
                && row
                    .pod_uid
                    .as_deref()
                    .is_some_and(|prev_uid| prev_uid != pods[0].pod_uid))
        {
            // Pod replacement detected: immediately revoke old admission, zero double-holder.
            let newly_detected = !pod_replacement_detected;
            pod_replacement_detected = true;
            next_accepted = false;
            if revocation_reason.is_none() {
                revocation_reason = Some("pod_replacement_detected".into());
                revoked_at = Some(now);
            }
            if newly_detected {
                audit_kind = Some("mission.pod.replacement_detected".into());
                audit_payload = json!({
                    "operation_id": row.operation_id,
                    "mission_id": row.mission_id,
                    "previous_pod_uid": row.pod_uid,
                    "observed_pod_uids": pods.iter().map(|p| &p.pod_uid).collect::<Vec<_>>(),
                });
            }
        } else if let Some(pod) = pods.first() {
            let first_bind = row.pod_uid.is_none();
            next_pod_name = Some(pod.pod_name.clone());
            next_pod_uid = Some(pod.pod_uid.clone());

            let sa_matches = pod.service_account == self.worker_service_account;
            let image_matches = expected_image.is_some_and(|img| pod.image == img);

            let workload_identity = WorkloadIdentityV1 {
                issuer: self.workload_issuer.clone(),
                subject: format!(
                    "system:serviceaccount:{}:{}",
                    self.backend.namespace(),
                    pod.service_account
                ),
                tenant_id: self.tenant_id,
                installation_id: self.installation_id,
                instance_id: pod.pod_uid.clone(),
            };
            next_identity = Some(workload_identity);

            if !sa_matches || !image_matches {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("pod_spec_mismatch".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("pod_spec_mismatch".into());
                    revoked_at = Some(now);
                }
            } else if pod.oom_killed {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("oom_killed".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("oom_killed".into());
                    revoked_at = Some(now);
                }
                if !row.terminal {
                    audit_kind = Some("mission.pod.oom_killed".into());
                    audit_payload = json!({
                        "operation_id": row.operation_id,
                        "pod_uid": pod.pod_uid,
                        "exit_code": pod.exit_code,
                    });
                }
            } else if pod.evicted {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("evicted".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("evicted".into());
                    revoked_at = Some(now);
                }
                if !row.terminal {
                    audit_kind = Some("mission.pod.evicted".into());
                    audit_payload = json!({
                        "operation_id": row.operation_id,
                        "pod_uid": pod.pod_uid,
                    });
                }
            } else if exact_job
                .as_ref()
                .and_then(|j| j.terminal_reason.as_deref())
                == Some("deadline_exceeded")
            {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("deadline_exceeded".into());
                if revocation_reason.is_none() {
                    revocation_reason = Some("deadline_exceeded".into());
                    revoked_at = Some(now);
                }
            } else if pod.phase == "Failed" {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some(format!("pod_failed:exit_{}", pod.exit_code.unwrap_or(-1)));
            } else if pod.phase == "Succeeded" {
                next_accepted = false;
                next_state = MissionOperationStateV1::PodObserved;
                terminal = true;
                terminal_reason = Some("succeeded".into());
            } else if row.cancel_requested || row.remove_requested {
                next_accepted = false;
            } else if now >= row.expires_at {
                next_accepted = false;
                if revocation_reason.is_none() {
                    revocation_reason = Some("mission_expired".into());
                    revoked_at = Some(now);
                }
            } else if !pod_replacement_detected && revoked_at.is_none() {
                next_state = MissionOperationStateV1::PodObserved;
                next_accepted = true;
                if first_bind {
                    audit_kind = Some("mission.pod.observed".into());
                    audit_payload = json!({
                        "operation_id": row.operation_id,
                        "mission_id": row.mission_id,
                        "job_uid": job_uid,
                        "pod_name": pod.pod_name,
                        "pod_uid": pod.pod_uid,
                    });
                }
            }
        } else {
            // Zero Pods observed for this Job UID.
            if let Some(reason) = exact_job
                .as_ref()
                .and_then(|j| j.terminal_reason.as_deref())
                && reason == "deadline_exceeded"
            {
                next_accepted = false;
                next_state = MissionOperationStateV1::Failed;
                terminal = true;
                terminal_reason = Some("deadline_exceeded".into());
            }
            if row.cancel_requested && (job_uid_absent || terminal) {
                next_state = MissionOperationStateV1::Cancelled;
                next_accepted = false;
                terminal = true;
                if terminal_reason.is_none() {
                    terminal_reason = Some("cancelled".into());
                }
            }
        }

        if row.cancel_requested && !row.remove_requested && (job_uid_absent || terminal) {
            next_state = MissionOperationStateV1::Cancelled;
            next_accepted = false;
            terminal = true;
            if terminal_reason.is_none() {
                terminal_reason = Some("cancelled".into());
            }
        }

        if row.remove_requested {
            next_accepted = false;
        }

        let updated = self
            .store
            .apply_reconciled_observation(ReconciledMissionUpdate {
                operation_id: row.operation_id,
                installation_id: self.installation_id,
                tenant_id: self.tenant_id,
                actor_id: actor_id.to_owned(),
                now_unix: now,
                state: next_state,
                accepted: next_accepted,
                job_uid: Some(job_uid),
                job_resource_version: job_rv,
                pod_name: next_pod_name,
                pod_uid: next_pod_uid,
                pod_replacement_detected,
                identity: next_identity,
                terminal,
                terminal_reason,
                resources_absent: job_uid_absent && pods.is_empty(),
                cleanup_confirmed: false,
                revocation_reason,
                revoked_at,
                quota_held: true,
                audit_kind,
                audit_payload,
            })?;
        Ok(updated.to_observation(now))
    }
}

fn load_kubernetes_credentials(config: &AifmKubernetesConfigV1) -> Result<KubernetesCredentials> {
    let ca_abs =
        control_fs::absolute_path(&config.ca_file).context("invalid Kubernetes ca_file")?;
    let ca = control_fs::PrivateFile::open(&ca_abs, 65_536)
        .context("Kubernetes ca_file must be a private regular file")?;
    match (
        &config.bearer_token_file,
        &config.client_cert_file,
        &config.client_key_file,
    ) {
        (Some(token_path), None, None) => {
            let abs = control_fs::absolute_path(token_path)
                .context("invalid Kubernetes bearer_token_file")?;
            let token = control_fs::PrivateFile::open(&abs, 8192)
                .context("Kubernetes bearer_token_file must be a private regular file")?;
            Ok(KubernetesCredentials::bearer(ca, token))
        }
        (None, Some(cert_path), Some(key_path)) => {
            let cert_abs = control_fs::absolute_path(cert_path)
                .context("invalid Kubernetes client_cert_file")?;
            let key_abs = control_fs::absolute_path(key_path)
                .context("invalid Kubernetes client_key_file")?;
            let cert = control_fs::PrivateFile::open(&cert_abs, 65_536)
                .context("Kubernetes client_cert_file must be a private regular file")?;
            let key = control_fs::PrivateFile::open(&key_abs, 16_384)
                .context("Kubernetes client_key_file must be a private regular file")?;
            Ok(KubernetesCredentials::mutual_tls(ca, cert, key))
        }
        _ => anyhow::bail!(
            "AIFM Kubernetes config must specify either bearer_token_file OR both client_cert_file and client_key_file"
        ),
    }
}

fn read_bounded_policy_file(path: &Path) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new().read(true).open(path)?;
    let mut buf = Vec::new();
    file.take((MAX_AIFM_POLICY_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    ensure!(
        !buf.is_empty() && buf.len() <= MAX_AIFM_POLICY_BYTES,
        "policy file exceeds size bound"
    );
    Ok(buf)
}

fn canonical_json_sha256<T: Serialize>(value: &T) -> Result<String> {
    let val = serde_json::to_value(value)?;
    let mut out = Vec::new();
    write_canonical_json(&val, &mut out)?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(&out))))
}

fn write_canonical_json(value: &Value, output: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Object(map) => {
            output.push(b'{');
            let sorted: std::collections::BTreeMap<_, _> = map.iter().collect();
            for (index, (k, v)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                serde_json::to_writer(&mut *output, k)?;
                output.push(b':');
                write_canonical_json(v, output)?;
            }
            output.push(b'}');
        }
        Value::Array(items) => {
            output.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                write_canonical_json(item, output)?;
            }
            output.push(b']');
        }
        scalar => serde_json::to_writer(&mut *output, scalar)?,
    }
    Ok(())
}
