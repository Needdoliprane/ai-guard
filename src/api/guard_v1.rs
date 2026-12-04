//! Dedicated Unleash GuardPort v1 / v1.1 (`EXT-GUARD`) HTTP router.
//!
//! Mounts `/v1/health`, `/v1/capabilities`, `/v1/evaluate`, `/v1/revocations`,
//! `/v1/revocations/{revocation_id}`, `/v1/policy/summary`, and
//! `/v1/audit/{audit_ref}` without modifying `/healthz`, `/api/v1/decide`,
//! `/api/decide`, supervision, owned human, or AIFM-023 endpoints.

use super::{
    GatewayState, TenantState,
    auth::{CredentialBinding, CredentialRole, bearer},
};
use crate::{
    audit::{
        HumanSourceAccess, Store,
        guard_v1::{
            GuardAuditLookup, GuardIdempotencyCheck, NewGuardEvaluation, StoredGuardEvaluation,
            StoredGuardRevocation,
        },
    },
    guard_v1::{
        APPROVAL_V1_PROFILE_ID, CONTRACT_V1, CONTRACT_V1_1, ContractVersion,
        DOMAIN_CANONICAL_REVOCATION_V1, GUARD_PORT_PROTOCOL_VERSION, MAX_GUARD_REQUEST_BYTES,
        MAX_GUARD_RESPONSE_BYTES, NONE_ACCEPTED_PROFILE_ID, jcs,
        policy::{
            GuardV1Config, GuardV1PolicyRules, JevFailurePolicy, MAX_ALLOW_TTL_MS,
            NormalizedEvaluateInput, evaluate_static,
        },
        wire::{
            GuardAuditReferenceResponseV1, GuardCapabilitiesBodyV1, GuardCapabilitiesResponseV1,
            GuardErrorCodeV1, GuardErrorDetailV1, GuardErrorResponseV1, GuardEvaluateRequestV1,
            GuardEvaluateRequestV1_1, GuardEvaluateResponseV1, GuardEvaluateResponseV1_1,
            GuardHealthResponseV1, GuardHealthResponseV1_1, GuardPolicySummaryResponseV1,
            GuardRevocationRequestV1, GuardRevocationResponseV1, ReasonEntryV1_1,
            SUPPORTED_EFFECT_CLASSES, WireGuardDecision, WireHealthStatus, WireValidationError,
            check_no_sensitive_text, sanitize_response_text, validate_non_empty_wire_field,
            validate_revocation_subject,
        },
    },
    model::Outcome,
    tls::PeerClientCert,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const HEADER_CONTRACT: &str = "x-unleash-guard-contract";
const HEADER_REQUEST_ID: &str = "x-unleash-request-id";
const HEADER_TIMEOUT_MS: &str = "x-unleash-timeout-ms";

pub(super) const GUARD_V1_TEMPLATES: &[&str] = &[
    "/v1/health",
    "/v1/capabilities",
    "/v1/evaluate",
    "/v1/revocations",
    "/v1/revocations/{revocation_id}",
    "/v1/policy/summary",
    "/v1/audit/{audit_ref}",
];

pub(super) fn is_guard_v1_template(template: &str, prefix: Option<&str>) -> bool {
    if GUARD_V1_TEMPLATES.contains(&template) {
        return true;
    }
    if let Some(prefix) = prefix
        && let Some(rest) = template.strip_prefix(prefix)
    {
        return GUARD_V1_TEMPLATES.contains(&rest);
    }
    false
}

/// Runtime state for `/v1/*` GuardPort endpoints inside `GatewayState`.
#[derive(Default)]
pub(super) struct GuardV1Runtime {
    config: GuardV1Config,
    explicit_enabled: bool,
    credential_index: HashMap<[u8; 32], CredentialBinding>,
    rates: Mutex<HashMap<String, (Instant, u32)>>,
}

impl GuardV1Runtime {
    pub(super) fn new(config: GuardV1Config, tenant_order: &[String]) -> anyhow::Result<Self> {
        config.validate()?;
        let mut tenant_positions = HashMap::new();
        for (idx, tenant_id) in tenant_order.iter().enumerate() {
            tenant_positions.insert(tenant_id.as_str(), idx);
        }
        for tenant_id in config.tenants.keys() {
            anyhow::ensure!(
                tenant_positions.contains_key(tenant_id.as_str()),
                "guard_v1 tenant '{}' is not registered on this gateway",
                tenant_id
            );
        }

        let mut credential_index = HashMap::new();
        let mut register_token =
            |tenant_index: usize, role: CredentialRole, token: &str| -> anyhow::Result<()> {
                let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
                anyhow::ensure!(
                    credential_index
                        .insert(digest, CredentialBinding { tenant_index, role })
                        .is_none(),
                    "ambiguous or duplicate guard_v1 machine token"
                );
                Ok(())
            };

        for (tenant_id, cfg) in &config.tenants {
            let tenant_index = tenant_positions[tenant_id.as_str()];
            if let Some(tok) = &cfg.runner_token {
                register_token(tenant_index, CredentialRole::Runner, tok)?;
            }
            if let Some(tok) = &cfg.viewer_token {
                register_token(tenant_index, CredentialRole::Viewer, tok)?;
            }
        }
        if tenant_order.len() == 1 && !config.tenants.contains_key(&tenant_order[0]) {
            if let Some(tok) = &config.default_tenant.runner_token {
                register_token(0, CredentialRole::Runner, tok)?;
            }
            if let Some(tok) = &config.default_tenant.viewer_token {
                register_token(0, CredentialRole::Viewer, tok)?;
            }
        }

        Ok(Self {
            config,
            explicit_enabled: true,
            credential_index,
            rates: Mutex::new(HashMap::new()),
        })
    }

    pub(super) fn explicit_enabled(&self) -> bool {
        self.explicit_enabled
    }

    pub(super) fn path_prefix(&self) -> Option<&str> {
        self.config.path_prefix.as_deref()
    }

    fn has_dedicated_credentials(&self) -> bool {
        !self.credential_index.is_empty()
    }

    fn lookup_dedicated_token(&self, token: &str) -> Option<CredentialBinding> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        self.credential_index.get(&digest).copied()
    }

    fn check_rate_limit(&self, tenant_id: &str, max_per_sec: u32) -> Result<(), u64> {
        let mut guard = self.rates.lock().map_err(|_| 1u64)?;
        let entry = guard
            .entry(tenant_id.to_owned())
            .or_insert_with(|| (Instant::now(), 0));
        if entry.0.elapsed() >= Duration::from_secs(1) {
            *entry = (Instant::now(), 0);
        }
        if entry.1 >= max_per_sec {
            return Err(1);
        }
        entry.1 += 1;
        Ok(())
    }
}

pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/evaluate", post(evaluate))
        .route("/v1/revocations", post(create_revocation))
        .route("/v1/revocations/{revocation_id}", get(get_revocation))
        .route("/v1/policy/summary", get(policy_summary))
        .route("/v1/audit/{audit_ref}", get(get_audit_reference))
}

struct GuardCallContext {
    contract: ContractVersion,
    request_id_header: Option<String>,
    client_timeout_ms: Option<u64>,
    tenant_index: usize,
    tenant: TenantState,
}

fn now_unix_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1u128, |d| d.as_millis());
    i64::try_from(millis).unwrap_or(i64::MAX).max(1)
}

fn format_audit_hash(raw: &str) -> String {
    if raw.starts_with("sha256:") {
        raw.to_owned()
    } else {
        format!("sha256:{raw}")
    }
}

fn build_json_response(
    status: StatusCode,
    bytes: Vec<u8>,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    retry_after_s: Option<u64>,
) -> Response {
    let mut response = (status, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(val) = HeaderValue::from_str(contract.as_str()) {
        headers.insert(HeaderName::from_static(HEADER_CONTRACT), val);
    }
    if let Some(req_id) = request_id_header
        && let Ok(val) = HeaderValue::from_str(req_id)
    {
        headers.insert(HeaderName::from_static(HEADER_REQUEST_ID), val);
    }
    if let Some(secs) = retry_after_s {
        let clamped = secs.clamp(1, 60);
        if let Ok(val) = HeaderValue::from_str(&clamped.to_string()) {
            headers.insert(header::RETRY_AFTER, val);
        }
    }
    response
}

#[allow(clippy::too_many_arguments)]
fn error_response(
    status: StatusCode,
    code: GuardErrorCodeV1,
    message: impl Into<String>,
    retryable: bool,
    retry_after_s: Option<u64>,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    body_request_id: Option<String>,
    audit_ref: Option<String>,
    existing_request_hash: Option<String>,
) -> Response {
    let payload = GuardErrorResponseV1 {
        schema_version: contract.as_str().to_owned(),
        error: GuardErrorDetailV1 {
            code,
            message: message.into(),
            retryable,
            retry_after_s,
            request_id: body_request_id.or_else(|| request_id_header.map(str::to_owned)),
            audit_ref,
            existing_request_hash,
        },
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| {
        br#"{"schema_version":"unleash.guard.v1","error":{"code":"INTERNAL_ERROR","message":"serialization failed","retryable":false,"retry_after_s":null,"request_id":null}}"#.to_vec()
    });
    build_json_response(status, bytes, contract, request_id_header, retry_after_s)
}

fn ok_json_response<T: Serialize>(
    payload: &T,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Response {
    match serde_json::to_vec(payload) {
        Ok(bytes) if bytes.len() <= MAX_GUARD_RESPONSE_BYTES => {
            build_json_response(StatusCode::OK, bytes, contract, request_id_header, None)
        }
        Ok(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "La réponse dépasse le plafond de taille GuardPort v1 (64 KiB).",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ),
        Err(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de sérialisation de la réponse GuardPort v1.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn error_box(
    status: StatusCode,
    code: GuardErrorCodeV1,
    message: impl Into<String>,
    retryable: bool,
    retry_after_s: Option<u64>,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    body_request_id: Option<String>,
    audit_ref: Option<String>,
    existing_request_hash: Option<String>,
) -> Box<Response> {
    Box::new(error_response(
        status,
        code,
        message,
        retryable,
        retry_after_s,
        contract,
        request_id_header,
        body_request_id,
        audit_ref,
        existing_request_hash,
    ))
}

fn parse_request_id_header(headers: &HeaderMap) -> Result<Option<String>, Box<Response>> {
    let Some(raw) = headers.get(HEADER_REQUEST_ID) else {
        return Ok(None);
    };
    let Ok(text) = raw.to_str() else {
        return Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "En-tête x-unleash-request-id non ASCII.",
            false,
            None,
            ContractVersion::V1,
            None,
            None,
            None,
            None,
        ));
    };
    if text.trim().is_empty() || text.len() > 512 || text.chars().any(char::is_control) {
        return Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "En-tête x-unleash-request-id invalide.",
            false,
            None,
            ContractVersion::V1,
            None,
            None,
            None,
            None,
        ));
    }
    Ok(Some(text.to_owned()))
}

fn negotiate_contract(
    headers: &HeaderMap,
    request_id_header: Option<&str>,
) -> Result<ContractVersion, Box<Response>> {
    let Some(raw) = headers.get(HEADER_CONTRACT) else {
        return Ok(ContractVersion::V1);
    };
    let Ok(text) = raw.to_str() else {
        return Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::UnsupportedContractVersion,
            "En-tête x-unleash-guard-contract invalide.",
            false,
            None,
            ContractVersion::V1,
            request_id_header,
            None,
            None,
            None,
        ));
    };
    ContractVersion::parse(text).ok_or_else(|| {
        error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::UnsupportedContractVersion,
            format!("Version de contrat non supportée : {text}."),
            false,
            None,
            ContractVersion::V1,
            request_id_header,
            None,
            None,
            None,
        )
    })
}

fn parse_timeout_header(
    headers: &HeaderMap,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Result<Option<u64>, Box<Response>> {
    let Some(raw) = headers.get(HEADER_TIMEOUT_MS) else {
        return Ok(None);
    };
    let parsed = raw
        .to_str()
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| (100..=60_000).contains(v));
    match parsed {
        Some(ms) => Ok(Some(ms)),
        None => Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidDeadline,
            "En-tête x-unleash-timeout-ms invalide (attendu 100..=60000).",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        )),
    }
}

/// Authenticate Bearer token, enforce role (`Runner` vs `Viewer`), and validate optional mTLS binding
/// BEFORE touching request body or path queries.
fn authenticate_guard_request(
    state: &GatewayState,
    headers: &HeaderMap,
    peer_cert: Option<&PeerClientCert>,
    require_runner: bool,
) -> Result<GuardCallContext, Box<Response>> {
    let request_id_header = parse_request_id_header(headers)?;
    let contract = negotiate_contract(headers, request_id_header.as_deref())?;
    let client_timeout_ms = parse_timeout_header(headers, contract, request_id_header.as_deref())?;

    if !state.valid_credentials {
        return Err(error_box(
            StatusCode::SERVICE_UNAVAILABLE,
            GuardErrorCodeV1::ServiceUnavailable,
            "Configuration d'identité passerelle invalide.",
            true,
            None,
            contract,
            request_id_header.as_deref(),
            None,
            None,
            None,
        ));
    }

    let Some(token) = bearer(headers) else {
        return Err(error_box(
            StatusCode::UNAUTHORIZED,
            GuardErrorCodeV1::Unauthorized,
            "Jeton Bearer requis.",
            false,
            None,
            contract,
            request_id_header.as_deref(),
            None,
            None,
            None,
        ));
    };

    let binding = if state.guard_v1.has_dedicated_credentials() {
        state.guard_v1.lookup_dedicated_token(token)
    } else {
        state.credential_index.lookup(token)
    };
    let Some(binding) = binding else {
        return Err(error_box(
            StatusCode::UNAUTHORIZED,
            GuardErrorCodeV1::Unauthorized,
            "Jeton Bearer invalide.",
            false,
            None,
            contract,
            request_id_header.as_deref(),
            None,
            None,
            None,
        ));
    };

    let Some(tenant) = state.tenants.get(binding.tenant_index).cloned() else {
        return Err(error_box(
            StatusCode::SERVICE_UNAVAILABLE,
            GuardErrorCodeV1::ServiceUnavailable,
            "Tenant authentifié introuvable.",
            true,
            None,
            contract,
            request_id_header.as_deref(),
            None,
            None,
            None,
        ));
    };

    if require_runner && binding.role != CredentialRole::Runner {
        return Err(error_box(
            StatusCode::FORBIDDEN,
            GuardErrorCodeV1::ForbiddenRole,
            "Le rôle Viewer ne peut pas invoquer cet endpoint d'écriture/évaluation.",
            false,
            None,
            contract,
            request_id_header.as_deref(),
            None,
            None,
            None,
        ));
    }

    let tenant_cfg = state.guard_v1.config.for_tenant(&tenant.tenant_id);
    if !tenant_cfg.mtls_allowed_identities.is_empty()
        && peer_cert.is_none_or(|cert| {
            !tenant_cfg
                .mtls_allowed_identities
                .iter()
                .any(|allowed| cert.matches_allowed(allowed))
        })
    {
        return Err(error_box(
            StatusCode::FORBIDDEN,
            GuardErrorCodeV1::MtlsIdentityMismatch,
            "Identité de certificat client mTLS absente ou non autorisée pour ce tenant.",
            false,
            None,
            contract,
            request_id_header.as_deref(),
            None,
            None,
            None,
        ));
    }

    Ok(GuardCallContext {
        contract,
        request_id_header,
        client_timeout_ms,
        tenant_index: binding.tenant_index,
        tenant,
    })
}

fn check_json_content_type(
    headers: &HeaderMap,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Result<(), Box<Response>> {
    let ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            media == "application/json" || media.ends_with("+json")
        });
    if ok {
        Ok(())
    } else {
        Err(error_box(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            GuardErrorCodeV1::UnsupportedMediaType,
            "Content-Type application/json requis.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ))
    }
}

async fn read_strict_json_value(
    body: Body,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Result<Value, Box<Response>> {
    let bytes = to_bytes(body, MAX_GUARD_REQUEST_BYTES).await.map_err(|_| {
        error_box(
            StatusCode::PAYLOAD_TOO_LARGE,
            GuardErrorCodeV1::PayloadTooLarge,
            "Corps de requête supérieur à la limite de 256 KiB.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        )
    })?;
    if std::str::from_utf8(&bytes).is_err() {
        return Err(error_box(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "Corps JSON non UTF-8.",
            false,
            None,
            contract,
            request_id_header,
            None,
            None,
            None,
        ));
    }
    crate::json::decode_unique(&bytes, 32).map_err(|err| {
        let msg = err.to_string();
        if msg.contains("duplicate JSON field") {
            error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::DuplicateJsonKey,
                "Clé JSON dupliquée refusée.",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            )
        } else {
            error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::InvalidRequest,
                "JSON malformé ou profondeur excessive.",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            )
        }
    })
}

fn deserialize_strict<T: serde::de::DeserializeOwned>(
    value: Value,
    contract: ContractVersion,
    request_id_header: Option<&str>,
) -> Result<T, Box<Response>> {
    serde_json::from_value(value).map_err(|err| {
        let msg = err.to_string();
        if msg.contains("unknown field") {
            error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::UnknownField,
                "Champ JSON inconnu refusé (schéma fermé).",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            )
        } else {
            error_box(
                StatusCode::BAD_REQUEST,
                GuardErrorCodeV1::InvalidRequest,
                "Charge utile non conforme au schéma GuardPort.",
                false,
                None,
                contract,
                request_id_header,
                None,
                None,
                None,
            )
        }
    })
}

fn map_validation_error(
    err: WireValidationError,
    contract: ContractVersion,
    request_id_header: Option<&str>,
    body_request_id: Option<String>,
) -> Response {
    let (code, message) = match err {
        WireValidationError::InvalidRequest(m) => (GuardErrorCodeV1::InvalidRequest, m),
        WireValidationError::SecretRejected(m) => (GuardErrorCodeV1::SecretRejected, m),
        WireValidationError::UnsupportedContract => (
            GuardErrorCodeV1::UnsupportedContractVersion,
            "schema_version non supporté ou incompatible avec x-unleash-guard-contract.",
        ),
        WireValidationError::InvalidDeadline(m) => (GuardErrorCodeV1::InvalidDeadline, m),
    };
    error_response(
        StatusCode::BAD_REQUEST,
        code,
        message,
        false,
        None,
        contract,
        request_id_header,
        body_request_id,
        None,
        None,
    )
}

async fn run_guard_store<T, F>(
    state: &GatewayState,
    ctx: &GuardCallContext,
    write: bool,
    op: F,
) -> Result<T, Box<Response>>
where
    T: Send + 'static,
    F: FnOnce(&Store, Option<&HumanSourceAccess<'_>>) -> anyhow::Result<T> + Send + 'static,
{
    let store = ctx
        .tenant
        .store
        .sqlite()
        .map_err(|_| {
            error_box(
                StatusCode::SERVICE_UNAVAILABLE,
                GuardErrorCodeV1::ServiceUnavailable,
                "GuardPort v1 requiert un stockage SQLite configuré pour ce tenant.",
                true,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
                None,
                None,
            )
        })?
        .clone();
    let owned = state.owned_human.clone();
    let tenant_index = ctx.tenant_index;
    let contract = ctx.contract;
    let req_hdr = ctx.request_id_header.clone();
    let usage = match &owned {
        Some(gw) => Some(gw.admit().map_err(|_| {
            error_box(
                StatusCode::SERVICE_UNAVAILABLE,
                GuardErrorCodeV1::ServiceUnavailable,
                "Source d'audit momentanément indisponible.",
                true,
                None,
                contract,
                req_hdr.as_deref(),
                None,
                None,
                None,
            )
        })?),
        None => None,
    };

    tokio::task::spawn_blocking(move || {
        let _usage = usage;
        if let Some(owned) = &owned {
            owned.with_guard_store_access(tenant_index, write, |access| op(&store, Some(access)))
        } else {
            op(&store, None)
        }
    })
    .await
    .map_err(|_| {
        error_box(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Tâche d'audit interrompue.",
            true,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        )
    })?
    .map_err(|_| {
        error_box(
            StatusCode::SERVICE_UNAVAILABLE,
            GuardErrorCodeV1::ServiceUnavailable,
            "Audit SQLite indisponible ou erreur de persistance.",
            true,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        )
    })
}

fn capabilities_body() -> GuardCapabilitiesBodyV1 {
    GuardCapabilitiesBodyV1 {
        protocol_version: GUARD_PORT_PROTOCOL_VERSION.to_owned(),
        contract_versions: vec![CONTRACT_V1.to_owned(), CONTRACT_V1_1.to_owned()],
        mapping_profiles: vec![
            NONE_ACCEPTED_PROFILE_ID.to_owned(),
            APPROVAL_V1_PROFILE_ID.to_owned(),
        ],
        default_mapping_profile: NONE_ACCEPTED_PROFILE_ID.to_owned(),
        supports_revocation: true,
        supports_suspend_resume: false,
        supports_execute_authorized_action: false,
        supports_remote_approval: true,
        supports_remote_policy_write: false,
        supports_policy_summary: true,
        supports_audit_reference: true,
        supported_obligations: Vec::new(),
        supported_effect_classes: SUPPORTED_EFFECT_CLASSES
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        max_timeout_ms: 60_000,
        recommended_timeout_ms: 5_000,
    }
}

async fn health(State(state): State<GatewayState>, request: Request) -> Response {
    let peer_cert = request.extensions().get::<PeerClientCert>().cloned();
    let ctx = match authenticate_guard_request(&state, request.headers(), peer_cert.as_ref(), false)
    {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };

    let store_ok = run_guard_store(&state, &ctx, false, |store, access| {
        Ok(store.guard_v1_health_check(access))
    })
    .await
    .unwrap_or(false);

    let tenant_cfg = state.guard_v1.config.for_tenant(&ctx.tenant.tenant_id);
    let rules = &tenant_cfg.rules;
    let status = if store_ok {
        WireHealthStatus::Healthy
    } else {
        WireHealthStatus::Unavailable
    };
    let checked_at_ms = now_unix_ms();
    let policy_version = rules.policy_revision.to_string();

    match ctx.contract {
        ContractVersion::V1 => {
            let mut resp = GuardHealthResponseV1 {
                schema_version: CONTRACT_V1.to_owned(),
                status,
                contract_version: CONTRACT_V1.to_owned(),
                policy_version,
                checked_at_ms,
                signature_sha256: None,
            };
            if let Some(key) = &tenant_cfg.hmac_key
                && resp.sign_hmac(key).is_err()
            {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Échec de signature HMAC de la réponse health.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            }
            ok_json_response(&resp, ctx.contract, ctx.request_id_header.as_deref())
        }
        ContractVersion::V1_1 => {
            let Ok(policy_digest) = rules.policy_digest() else {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Calcul du digest de politique impossible.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            };
            let mut resp = GuardHealthResponseV1_1 {
                schema_version: CONTRACT_V1_1.to_owned(),
                status,
                contract_version: CONTRACT_V1_1.to_owned(),
                policy_version,
                policy_revision: rules.policy_revision,
                policy_digest,
                capabilities: capabilities_body(),
                checked_at_ms,
                signature_sha256: None,
            };
            if let Some(key) = &tenant_cfg.hmac_key
                && resp.sign_hmac(key).is_err()
            {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Échec de signature HMAC de la réponse health v1.1.",
                    false,
                    None,
                    ctx.contract,
                    ctx.request_id_header.as_deref(),
                    None,
                    None,
                    None,
                );
            }
            ok_json_response(&resp, ctx.contract, ctx.request_id_header.as_deref())
        }
    }
}

async fn capabilities(State(state): State<GatewayState>, request: Request) -> Response {
    let peer_cert = request.extensions().get::<PeerClientCert>().cloned();
    let ctx = match authenticate_guard_request(&state, request.headers(), peer_cert.as_ref(), false)
    {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };
    let tenant_cfg = state.guard_v1.config.for_tenant(&ctx.tenant.tenant_id);
    let body = capabilities_body();
    let mut resp = GuardCapabilitiesResponseV1 {
        schema_version: CONTRACT_V1.to_owned(),
        protocol_version: body.protocol_version,
        contract_versions: body.contract_versions,
        mapping_profiles: body.mapping_profiles,
        default_mapping_profile: body.default_mapping_profile,
        supports_revocation: body.supports_revocation,
        supports_suspend_resume: body.supports_suspend_resume,
        supports_execute_authorized_action: body.supports_execute_authorized_action,
        supports_remote_approval: body.supports_remote_approval,
        supports_remote_policy_write: body.supports_remote_policy_write,
        supports_policy_summary: body.supports_policy_summary,
        supports_audit_reference: body.supports_audit_reference,
        supported_obligations: body.supported_obligations,
        supported_effect_classes: body.supported_effect_classes,
        max_timeout_ms: body.max_timeout_ms,
        recommended_timeout_ms: body.recommended_timeout_ms,
        checked_at_ms: now_unix_ms(),
        signature_sha256: None,
    };
    if let Some(key) = &tenant_cfg.hmac_key
        && resp.sign_hmac(key).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de signature HMAC capabilities.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }
    ok_json_response(&resp, ctx.contract, ctx.request_id_header.as_deref())
}

fn build_evaluate_response_from_row(
    row: &StoredGuardEvaluation,
    tenant_id: &str,
    incoming_request_id: &str,
    contract: ContractVersion,
    hmac_key: Option<&[u8]>,
    request_id_header: Option<&str>,
) -> Response {
    match contract {
        ContractVersion::V1 => {
            let mut resp = GuardEvaluateResponseV1 {
                schema_version: CONTRACT_V1.to_owned(),
                request_id: incoming_request_id.to_owned(),
                decision: row.decision,
                evaluation_id: row.evaluation_id.clone(),
                policy_version: row.policy_version.clone(),
                reason_code: row.reason_code.clone(),
                reason_message: row.reason_message.clone(),
                expires_at_ms: row.expires_at_ms,
                constraints: Vec::new(),
                signature_sha256: None,
            };
            if let Some(key) = hmac_key
                && resp.sign_hmac(key).is_err()
            {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Échec de signature HMAC de la réponse evaluate.",
                    false,
                    None,
                    contract,
                    request_id_header,
                    Some(incoming_request_id.to_owned()),
                    None,
                    None,
                );
            }
            ok_json_response(&resp, contract, request_id_header)
        }
        ContractVersion::V1_1 => {
            let policy_revision = row.policy_version.parse::<u64>().unwrap_or(1);
            let reasons = serde_json::from_str::<GuardEvaluateResponseV1_1>(&row.response_json)
                .map(|saved| saved.reasons)
                .unwrap_or_else(|_| {
                    vec![ReasonEntryV1_1 {
                        code: row.reason_code.clone(),
                        message: row.reason_message.clone(),
                        source: "policy".to_owned(),
                    }]
                });
            let mut resp = GuardEvaluateResponseV1_1 {
                schema_version: CONTRACT_V1_1.to_owned(),
                request_id: incoming_request_id.to_owned(),
                authorization_evaluation_id: row.evaluation_id.clone(),
                decision: row.decision,
                evaluation_id: row.evaluation_id.clone(),
                policy_version: row.policy_version.clone(),
                policy_revision,
                reason_code: row.reason_code.clone(),
                reason_message: row.reason_message.clone(),
                reasons,
                expires_at_ms: row.expires_at_ms,
                constraints: Vec::new(),
                audit_ref: format!("audit:{tenant_id}:seq:{}", row.audit_seq),
                request_hash: row.request_hash.clone(),
                signature_sha256: None,
            };
            if let Some(key) = hmac_key
                && resp.sign_hmac(key).is_err()
            {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    GuardErrorCodeV1::InternalError,
                    "Échec de signature HMAC de la réponse evaluate v1.1.",
                    false,
                    None,
                    contract,
                    request_id_header,
                    Some(incoming_request_id.to_owned()),
                    None,
                    None,
                );
            }
            ok_json_response(&resp, contract, request_id_header)
        }
    }
}

fn compute_allow_expiry(
    now_ms: i64,
    action_deadline_ms: i64,
    default_allow_ttl_ms: u64,
) -> Option<i64> {
    if action_deadline_ms <= now_ms {
        return None;
    }
    let ttl_cap = default_allow_ttl_ms.min(MAX_ALLOW_TTL_MS) as i64;
    let exp = action_deadline_ms.min(now_ms.saturating_add(ttl_cap));
    (exp > now_ms).then_some(exp)
}

fn compute_approval_expiry(
    now_ms: i64,
    action_deadline_ms: i64,
    default_approval_ttl_ms: u64,
) -> Option<i64> {
    if action_deadline_ms <= now_ms {
        return None;
    }
    let exp = action_deadline_ms.min(now_ms.saturating_add(default_approval_ttl_ms as i64));
    (exp > now_ms).then_some(exp)
}

fn compute_server_budget_ms(
    client_timeout_ms: Option<u64>,
    rules: &GuardV1PolicyRules,
    now_ms: i64,
    action_deadline_ms: i64,
) -> u64 {
    let base_budget_ms = client_timeout_ms
        .map(|t| t.saturating_sub(200).max(50))
        .unwrap_or(rules.default_server_budget_ms);
    let remaining_action_ms = action_deadline_ms
        .saturating_sub(now_ms)
        .saturating_sub(100);
    if remaining_action_ms <= 0 {
        0
    } else {
        base_budget_ms.min(remaining_action_ms as u64)
    }
}

async fn evaluate(State(state): State<GatewayState>, request: Request) -> Response {
    let started_at = Instant::now();
    let (parts, body) = request.into_parts();
    let peer_cert = parts.extensions.get::<PeerClientCert>().cloned();
    let ctx = match authenticate_guard_request(&state, &parts.headers, peer_cert.as_ref(), true) {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };

    let tenant_cfg = state
        .guard_v1
        .config
        .for_tenant(&ctx.tenant.tenant_id)
        .clone();
    let rules = &tenant_cfg.rules;

    if let Err(retry_after_s) = state
        .guard_v1
        .check_rate_limit(&ctx.tenant.tenant_id, rules.max_requests_per_second)
    {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            GuardErrorCodeV1::RateLimited,
            "Quota de requêtes GuardPort v1 dépassé pour ce tenant.",
            true,
            Some(retry_after_s),
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }

    if let Err(resp) = check_json_content_type(
        &parts.headers,
        ctx.contract,
        ctx.request_id_header.as_deref(),
    ) {
        return *resp;
    }

    let raw_value =
        match read_strict_json_value(body, ctx.contract, ctx.request_id_header.as_deref()).await {
            Ok(v) => v,
            Err(resp) => return *resp,
        };

    // Validate body schema_version against negotiated x-unleash-guard-contract before strict DTO parse
    // so mismatched contract versions cleanly report UNSUPPORTED_CONTRACT_VERSION.
    if let Some(sv) = raw_value.get("schema_version").and_then(Value::as_str)
        && sv != ctx.contract.as_str()
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::UnsupportedContractVersion,
            format!(
                "schema_version '{sv}' incompatible avec le contrat négocié '{}'.",
                ctx.contract.as_str()
            ),
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            raw_value
                .get("request_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            None,
            None,
        );
    }

    let input = match ctx.contract {
        ContractVersion::V1 => {
            let req: GuardEvaluateRequestV1 =
                match deserialize_strict(raw_value, ctx.contract, ctx.request_id_header.as_deref())
                {
                    Ok(r) => r,
                    Err(resp) => return *resp,
                };
            let body_req_id = req.request_id.clone();
            match NormalizedEvaluateInput::from_v1(&req, &state.redactor) {
                Ok(i) => i,
                Err(err) => {
                    return map_validation_error(
                        err,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(body_req_id),
                    );
                }
            }
        }
        ContractVersion::V1_1 => {
            let req: GuardEvaluateRequestV1_1 =
                match deserialize_strict(raw_value, ctx.contract, ctx.request_id_header.as_deref())
                {
                    Ok(r) => r,
                    Err(resp) => return *resp,
                };
            let body_req_id = req.request_id.clone();
            match NormalizedEvaluateInput::from_v1_1(&req, &state.redactor) {
                Ok(i) => i,
                Err(err) => {
                    return map_validation_error(
                        err,
                        ctx.contract,
                        ctx.request_id_header.as_deref(),
                        Some(body_req_id),
                    );
                }
            }
        }
    };

    // 1. Pre-check dual idempotency on (request_id) and (evaluation_id) BEFORE Jev/policy work.
    let req_id_check = input.request_id.clone();
    let eval_id_check = input.authorization_evaluation_id.clone();
    let req_hash_check = input.canonical_request_hash.clone();
    let precheck = match run_guard_store(&state, &ctx, false, move |store, access| {
        store.guard_v1_check_evaluation_idempotency(
            access,
            &req_id_check,
            &eval_id_check,
            &req_hash_check,
        )
    })
    .await
    {
        Ok(check) => check,
        Err(resp) => return *resp,
    };

    match precheck {
        GuardIdempotencyCheck::Replay(existing) => {
            return build_evaluate_response_from_row(
                &existing,
                &ctx.tenant.tenant_id,
                &input.request_id,
                ctx.contract,
                tenant_cfg.hmac_key.as_deref(),
                ctx.request_id_header.as_deref(),
            );
        }
        GuardIdempotencyCheck::Conflict {
            existing_request_hash,
            audit_ref,
        } => {
            return error_response(
                StatusCode::CONFLICT,
                GuardErrorCodeV1::IdempotencyConflict,
                "request_id ou evaluation_id déjà engagé avec un payload canonique différent.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(input.request_id),
                Some(audit_ref),
                Some(existing_request_hash),
            );
        }
        GuardIdempotencyCheck::New => {}
    }

    let now_ms = now_unix_ms();

    // 2. Durable revocation check (runs BEFORE Phase 2 approval and static policy!).
    let subject_keys = input.subject_keys_for_revocation();
    let project_id = input.project_id.clone();
    let active_rev = match run_guard_store(&state, &ctx, false, move |store, access| {
        store.guard_v1_find_active_revocation(access, &subject_keys, project_id.as_deref())
    })
    .await
    {
        Ok(rev) => rev,
        Err(resp) => return *resp,
    };

    let (decision, reason_code, reason_message, reasons, expires_at_ms) = if let Some(rev) =
        active_rev
    {
        let msg = sanitize_response_text(
            &format!(
                "Sujet révoqué ({}, réf. {}).",
                rev.subject_key, rev.remote_ref
            ),
            &state.redactor,
        );
        (
            WireGuardDecision::Deny,
            "SUBJECT_REVOKED".to_owned(),
            msg.clone(),
            vec![ReasonEntryV1_1 {
                code: "SUBJECT_REVOKED".to_owned(),
                message: msg,
                source: "revocation".to_owned(),
            }],
            None,
        )
    } else if let Some(approval) = &input.approval_resolution {
        // 3. Phase 2 human approval resolution check.
        let prev_id = approval.previous_evaluation_id.clone();
        let prior = match run_guard_store(&state, &ctx, false, move |store, access| {
            store.guard_v1_get_evaluation(access, &prev_id)
        })
        .await
        {
            Ok(p) => p,
            Err(resp) => return *resp,
        };
        let Some(prior) = prior else {
            return error_response(
                StatusCode::CONFLICT,
                GuardErrorCodeV1::ApprovalStateConflict,
                "Évaluation phase 1 introuvable pour ce tenant.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(input.request_id),
                None,
                None,
            );
        };
        if prior.decision != WireGuardDecision::RequireApproval {
            return error_response(
                StatusCode::CONFLICT,
                GuardErrorCodeV1::ApprovalStateConflict,
                "L'évaluation référencée n'était pas en état require_approval.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(input.request_id),
                Some(format!(
                    "audit:{}:seq:{}",
                    ctx.tenant.tenant_id, prior.audit_seq
                )),
                None,
            );
        }
        if prior.action_id != input.action_id
            || prior.intent_digest != input.intent_digest
            || prior.target_scope != input.target_scope
        {
            return error_response(
                StatusCode::CONFLICT,
                GuardErrorCodeV1::ApprovalStateConflict,
                "Dérive détectée entre la phase 1 et la phase 2 (action_id, intent_digest ou target_scope).",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                Some(input.request_id),
                Some(format!(
                    "audit:{}:seq:{}",
                    ctx.tenant.tenant_id, prior.audit_seq
                )),
                None,
            );
        }
        if prior.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
            let msg = "La fenêtre d'approbation phase 1 a expiré.".to_owned();
            (
                WireGuardDecision::Deny,
                "APPROVAL_EXPIRED".to_owned(),
                msg.clone(),
                vec![ReasonEntryV1_1 {
                    code: "APPROVAL_EXPIRED".to_owned(),
                    message: msg,
                    source: "approval".to_owned(),
                }],
                None,
            )
        } else if approval.decision == "denied" {
            let msg = sanitize_response_text(
                &format!("Action refusée par l'approbateur ({}).", approval.actor_id),
                &state.redactor,
            );
            (
                WireGuardDecision::Deny,
                "APPROVAL_DENIED".to_owned(),
                msg.clone(),
                vec![ReasonEntryV1_1 {
                    code: "APPROVAL_DENIED".to_owned(),
                    message: msg,
                    source: "approval".to_owned(),
                }],
                None,
            )
        } else {
            match compute_allow_expiry(now_ms, input.action_deadline_ms, rules.default_allow_ttl_ms)
            {
                Some(exp) => {
                    let msg = sanitize_response_text(
                        &format!(
                            "Approbation opérateur validée ({}, réf. {}).",
                            approval.actor_id, approval.approval_id
                        ),
                        &state.redactor,
                    );
                    (
                        WireGuardDecision::Allow,
                        "APPROVAL_GRANTED".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "APPROVAL_GRANTED".to_owned(),
                            message: msg,
                            source: "approval".to_owned(),
                        }],
                        Some(exp),
                    )
                }
                None => {
                    let msg =
                        "Échéance de l'action dépassée lors de la validation phase 2.".to_owned();
                    (
                        WireGuardDecision::Deny,
                        "DEADLINE_EXPIRED".to_owned(),
                        msg.clone(),
                        vec![ReasonEntryV1_1 {
                            code: "DEADLINE_EXPIRED".to_owned(),
                            message: msg,
                            source: "deadline".to_owned(),
                        }],
                        None,
                    )
                }
            }
        }
    } else {
        // 4. Static multi-effect policy + optional budget-bounded Jev arbitration.
        let base_policy = state.policy.current_policy();
        let static_out = evaluate_static(&input, rules, &base_policy, now_ms);
        let mut final_decision = static_out.decision;
        let mut final_code = static_out.reason_code.to_owned();
        let mut final_msg = sanitize_response_text(&static_out.reason_message, &state.redactor);
        let mut final_reasons = static_out.reasons;

        if static_out.consult_jev
            && let Some(jev) = &state.jev
        {
            let total_budget_ms = compute_server_budget_ms(
                ctx.client_timeout_ms,
                rules,
                now_ms,
                input.action_deadline_ms,
            );
            let elapsed_ms = started_at.elapsed().as_millis() as u64;
            let remaining_ms = total_budget_ms.saturating_sub(elapsed_ms);
            let jev_timeout_ms = rules
                .jev_max_timeout_ms
                .min(remaining_ms.saturating_sub(150));

            if jev_timeout_ms < 200 {
                match rules.jev_fail_mode {
                    JevFailurePolicy::Unavailable => {
                        return error_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            GuardErrorCodeV1::BudgetExhausted,
                            "Budget temporel restant insuffisant pour consulter Jev avant l'échéance client.",
                            true,
                            None,
                            ctx.contract,
                            ctx.request_id_header.as_deref(),
                            Some(input.request_id),
                            None,
                            None,
                        );
                    }
                    JevFailurePolicy::RequireApproval => {
                        final_decision = WireGuardDecision::RequireApproval;
                        final_code = "JEV_REVIEW_REQUIRED".to_owned();
                        final_msg =
                            "Budget Jev insuffisant : approbation opérateur requise.".to_owned();
                        final_reasons.push(ReasonEntryV1_1 {
                            code: final_code.clone(),
                            message: final_msg.clone(),
                            source: "jev".to_owned(),
                        });
                    }
                }
            } else {
                let guard_state = json!({
                    "action_kind": input.action_kind,
                    "verb": input.verb,
                    "subject_kind": input.subject_kind,
                    "target_scope": input.target_scope,
                    "resources": input.resources,
                    "isolation_mode": input.isolation_mode,
                    "policy_profile": rules.profile.as_str(),
                });
                match jev
                    .evaluate_guard_with_timeout(
                        guard_state,
                        &state.redactor,
                        Duration::from_millis(jev_timeout_ms),
                    )
                    .await
                {
                    Ok(eval) => match eval.outcome {
                        Outcome::Allow => {
                            final_decision = WireGuardDecision::Allow;
                            final_code = "JEV_ALLOW".to_owned();
                            final_msg = "Action autorisée après arbitrage Jev.".to_owned();
                            final_reasons.push(ReasonEntryV1_1 {
                                code: final_code.clone(),
                                message: final_msg.clone(),
                                source: "jev".to_owned(),
                            });
                        }
                        Outcome::Deny => {
                            final_decision = WireGuardDecision::Deny;
                            final_code = "JEV_DENY".to_owned();
                            final_msg = "Action refusée par l'arbitre Jev.".to_owned();
                            final_reasons.push(ReasonEntryV1_1 {
                                code: final_code.clone(),
                                message: final_msg.clone(),
                                source: "jev".to_owned(),
                            });
                        }
                        Outcome::Review => {
                            final_decision = WireGuardDecision::RequireApproval;
                            final_code = "JEV_REVIEW_REQUIRED".to_owned();
                            final_msg = "L'arbitre Jev demande une validation humaine.".to_owned();
                            final_reasons.push(ReasonEntryV1_1 {
                                code: final_code.clone(),
                                message: final_msg.clone(),
                                source: "jev".to_owned(),
                            });
                        }
                    },
                    Err(err) => {
                        let is_timeout = err.is_timeout();
                        match rules.jev_fail_mode {
                            JevFailurePolicy::Unavailable => {
                                return error_response(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    if is_timeout {
                                        GuardErrorCodeV1::BudgetExhausted
                                    } else {
                                        GuardErrorCodeV1::UpstreamJevUnavailable
                                    },
                                    if is_timeout {
                                        "Délai Jev dépassé dans le budget serveur imparti."
                                    } else {
                                        "Arbitre Jev indisponible."
                                    },
                                    true,
                                    None,
                                    ctx.contract,
                                    ctx.request_id_header.as_deref(),
                                    Some(input.request_id),
                                    None,
                                    None,
                                );
                            }
                            JevFailurePolicy::RequireApproval => {
                                final_decision = WireGuardDecision::RequireApproval;
                                final_code = "JEV_REVIEW_REQUIRED".to_owned();
                                final_msg =
                                    "Jev indisponible ou expiré : approbation opérateur requise."
                                        .to_owned();
                                final_reasons.push(ReasonEntryV1_1 {
                                    code: final_code.clone(),
                                    message: final_msg.clone(),
                                    source: "jev".to_owned(),
                                });
                            }
                        }
                    }
                }
            }
        }

        let post_now_ms = now_unix_ms();
        let expiry = match final_decision {
            WireGuardDecision::Allow => {
                match compute_allow_expiry(
                    post_now_ms,
                    input.action_deadline_ms,
                    rules.default_allow_ttl_ms,
                ) {
                    Some(exp) => Some(exp),
                    None => {
                        final_decision = WireGuardDecision::Deny;
                        final_code = "DEADLINE_EXPIRED".to_owned();
                        final_msg =
                            "Échéance dépassée avant finalisation de l'autorisation.".to_owned();
                        None
                    }
                }
            }
            WireGuardDecision::RequireApproval => compute_approval_expiry(
                post_now_ms,
                input.action_deadline_ms,
                rules.default_approval_ttl_ms,
            ),
            WireGuardDecision::Deny => None,
        };
        (final_decision, final_code, final_msg, final_reasons, expiry)
    };

    // 5. Prepare canonical response JSON and commit atomically into SQLite audit log.
    let policy_version = rules.policy_revision.to_string();
    let observed_at_ms = now_unix_ms();
    let stored_response_json = match ctx.contract {
        ContractVersion::V1 => serde_json::to_string(&GuardEvaluateResponseV1 {
            schema_version: CONTRACT_V1.to_owned(),
            request_id: input.request_id.clone(),
            decision,
            evaluation_id: input.authorization_evaluation_id.clone(),
            policy_version: policy_version.clone(),
            reason_code: reason_code.clone(),
            reason_message: reason_message.clone(),
            expires_at_ms,
            constraints: Vec::new(),
            signature_sha256: None,
        }),
        ContractVersion::V1_1 => serde_json::to_string(&GuardEvaluateResponseV1_1 {
            schema_version: CONTRACT_V1_1.to_owned(),
            request_id: input.request_id.clone(),
            authorization_evaluation_id: input.authorization_evaluation_id.clone(),
            decision,
            evaluation_id: input.authorization_evaluation_id.clone(),
            policy_version: policy_version.clone(),
            policy_revision: rules.policy_revision,
            reason_code: reason_code.clone(),
            reason_message: reason_message.clone(),
            reasons,
            expires_at_ms,
            constraints: Vec::new(),
            audit_ref: String::new(),
            request_hash: input.canonical_request_hash.clone(),
            signature_sha256: None,
        }),
    };
    let Ok(stored_response_json) = stored_response_json else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Sérialisation de la décision échouée.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(input.request_id),
            None,
            None,
        );
    };

    let req_id_save = input.request_id.clone();
    let eval_id_save = input.authorization_evaluation_id.clone();
    let action_id_save = input.action_id.clone();
    let req_hash_save = input.canonical_request_hash.clone();
    let intent_digest_save = input.intent_digest.clone();
    let target_scope_save = input.target_scope.clone();
    let project_id_save = input.project_id.clone();
    let agent_id_save = input.agent_id.clone();

    let committed = match run_guard_store(&state, &ctx, true, move |store, access| {
        store.guard_v1_record_evaluation(
            access,
            NewGuardEvaluation {
                request_id: &req_id_save,
                evaluation_id: &eval_id_save,
                action_id: &action_id_save,
                request_hash: &req_hash_save,
                decision,
                reason_code: &reason_code,
                reason_message: &reason_message,
                policy_version: &policy_version,
                expires_at_ms,
                response_json: &stored_response_json,
                intent_digest: &intent_digest_save,
                target_scope: &target_scope_save,
                project_id: project_id_save.as_deref(),
                agent_id: agent_id_save.as_deref(),
                observed_at_ms,
            },
        )
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return *resp,
    };

    match committed {
        GuardIdempotencyCheck::Replay(row) => build_evaluate_response_from_row(
            &row,
            &ctx.tenant.tenant_id,
            &input.request_id,
            ctx.contract,
            tenant_cfg.hmac_key.as_deref(),
            ctx.request_id_header.as_deref(),
        ),
        GuardIdempotencyCheck::Conflict {
            existing_request_hash,
            audit_ref,
        } => error_response(
            StatusCode::CONFLICT,
            GuardErrorCodeV1::IdempotencyConflict,
            "Conflit d'idempotence concurrent sur request_id ou evaluation_id.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(input.request_id),
            Some(audit_ref),
            Some(existing_request_hash),
        ),
        GuardIdempotencyCheck::New => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "État de persistance inattendu.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(input.request_id),
            None,
            None,
        ),
    }
}

fn build_revocation_response(
    row: &StoredGuardRevocation,
    tenant_id: &str,
    contract: ContractVersion,
    hmac_key: Option<&[u8]>,
    request_id_header: Option<&str>,
) -> Response {
    let mut resp = GuardRevocationResponseV1 {
        schema_version: CONTRACT_V1.to_owned(),
        request_id: row.request_id.clone(),
        revocation_id: row.revocation_id.clone(),
        remote_ref: row.remote_ref.clone(),
        status: "revoked".to_owned(),
        subject_kind: row.subject_kind.clone(),
        subject_key: row.subject_key.clone(),
        scope: row.scope.clone(),
        project_id: row.project_id.clone(),
        reason: row.reason.clone(),
        revision: row.revision,
        revoked_at_ms: row.revoked_at_ms,
        audit_ref: format!("audit:{tenant_id}:seq:{}", row.audit_seq),
        signature_sha256: None,
    };
    if let Some(key) = hmac_key
        && resp.sign_hmac(key).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de signature HMAC de la réponse revocation.",
            false,
            None,
            contract,
            request_id_header,
            Some(row.request_id.clone()),
            None,
            None,
        );
    }
    ok_json_response(&resp, contract, request_id_header)
}

async fn create_revocation(State(state): State<GatewayState>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let peer_cert = parts.extensions.get::<PeerClientCert>().cloned();
    let ctx = match authenticate_guard_request(&state, &parts.headers, peer_cert.as_ref(), true) {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };

    let tenant_cfg = state
        .guard_v1
        .config
        .for_tenant(&ctx.tenant.tenant_id)
        .clone();
    if let Err(retry_after_s) = state.guard_v1.check_rate_limit(
        &ctx.tenant.tenant_id,
        tenant_cfg.rules.max_requests_per_second,
    ) {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            GuardErrorCodeV1::RateLimited,
            "Quota de requêtes GuardPort v1 dépassé pour ce tenant.",
            true,
            Some(retry_after_s),
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }

    if let Err(resp) = check_json_content_type(
        &parts.headers,
        ctx.contract,
        ctx.request_id_header.as_deref(),
    ) {
        return *resp;
    }

    let raw_value =
        match read_strict_json_value(body, ctx.contract, ctx.request_id_header.as_deref()).await {
            Ok(v) => v,
            Err(resp) => return *resp,
        };
    let req: GuardRevocationRequestV1 =
        match deserialize_strict(raw_value, ctx.contract, ctx.request_id_header.as_deref()) {
            Ok(r) => r,
            Err(resp) => return *resp,
        };

    let body_req_id = req.request_id.clone();
    let validate_result = (|| -> Result<(), WireValidationError> {
        if !matches!(req.schema_version.as_str(), CONTRACT_V1 | CONTRACT_V1_1) {
            return Err(WireValidationError::UnsupportedContract);
        }
        validate_non_empty_wire_field(&req.request_id, 512)?;
        validate_non_empty_wire_field(&req.revocation_id, 512)?;
        validate_non_empty_wire_field(&req.subject_kind, 64)?;
        validate_non_empty_wire_field(&req.subject_key, 512)?;
        validate_non_empty_wire_field(&req.reason, 512)?;
        validate_non_empty_wire_field(&req.actor_id, 256)?;
        validate_revocation_subject(&req.subject_kind, &req.subject_key)?;
        match req.scope.as_str() {
            "global" => {
                if req.project_id.is_some() {
                    return Err(WireValidationError::InvalidRequest(
                        "project_id must be null when scope is global",
                    ));
                }
            }
            "project" => {
                let Some(pid) = req.project_id.as_deref() else {
                    return Err(WireValidationError::InvalidRequest(
                        "project_id is required when scope is project",
                    ));
                };
                validate_non_empty_wire_field(pid, 512)?;
                check_no_sensitive_text(pid, &state.redactor)?;
            }
            _ => {
                return Err(WireValidationError::InvalidRequest(
                    "scope must be global or project",
                ));
            }
        }
        if req.revision < 1 {
            return Err(WireValidationError::InvalidRequest("revision must be >= 1"));
        }
        check_no_sensitive_text(&req.subject_key, &state.redactor)?;
        check_no_sensitive_text(&req.reason, &state.redactor)?;
        check_no_sensitive_text(&req.actor_id, &state.redactor)?;
        Ok(())
    })();

    if let Err(err) = validate_result {
        return map_validation_error(
            err,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
        );
    }

    let semantic = json!({
        "revocation_id": req.revocation_id,
        "subject_kind": req.subject_kind,
        "subject_key": req.subject_key,
        "scope": req.scope,
        "project_id": req.project_id,
        "reason": req.reason,
        "revision": req.revision,
        "actor_id": req.actor_id,
    });
    let Ok(request_hash) =
        jcs::domain_jcs_sha256_prefixed(DOMAIN_CANONICAL_REVOCATION_V1, &semantic)
    else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Calcul du hash canonique de révocation échoué.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
            None,
            None,
        );
    };

    let revoked_at_ms = now_unix_ms();
    let committed = match run_guard_store(&state, &ctx, true, move |store, access| {
        store.guard_v1_record_revocation(access, &req, &request_hash, revoked_at_ms)
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return *resp,
    };

    match committed {
        GuardIdempotencyCheck::Replay(row) => build_revocation_response(
            &row,
            &ctx.tenant.tenant_id,
            ctx.contract,
            tenant_cfg.hmac_key.as_deref(),
            ctx.request_id_header.as_deref(),
        ),
        GuardIdempotencyCheck::Conflict {
            existing_request_hash,
            audit_ref,
        } => error_response(
            StatusCode::CONFLICT,
            GuardErrorCodeV1::IdempotencyConflict,
            "revocation_id ou request_id déjà engagé avec un payload canonique différent.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
            Some(audit_ref),
            Some(existing_request_hash),
        ),
        GuardIdempotencyCheck::New => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "État de persistance de révocation inattendu.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            Some(body_req_id),
            None,
            None,
        ),
    }
}

fn is_valid_path_token(raw: &str, max_len: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max_len
        && !raw.contains("..")
        && !raw.contains('/')
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
}

async fn get_revocation(
    State(state): State<GatewayState>,
    Path(revocation_id): Path<String>,
    request: Request,
) -> Response {
    let peer_cert = request.extensions().get::<PeerClientCert>().cloned();
    let ctx = match authenticate_guard_request(&state, request.headers(), peer_cert.as_ref(), false)
    {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };
    if !is_valid_path_token(&revocation_id, 512) {
        return error_response(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "Identifiant revocation_id invalide.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }

    let lookup_id = revocation_id.clone();
    let found = match run_guard_store(&state, &ctx, false, move |store, access| {
        store.guard_v1_get_revocation(access, &lookup_id)
    })
    .await
    {
        Ok(r) => r,
        Err(resp) => return *resp,
    };

    let Some(row) = found else {
        return error_response(
            StatusCode::NOT_FOUND,
            GuardErrorCodeV1::NotFound,
            "Révocation introuvable pour ce tenant.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    };

    let tenant_cfg = state.guard_v1.config.for_tenant(&ctx.tenant.tenant_id);
    build_revocation_response(
        &row,
        &ctx.tenant.tenant_id,
        ctx.contract,
        tenant_cfg.hmac_key.as_deref(),
        ctx.request_id_header.as_deref(),
    )
}

async fn policy_summary(State(state): State<GatewayState>, request: Request) -> Response {
    let peer_cert = request.extensions().get::<PeerClientCert>().cloned();
    let ctx = match authenticate_guard_request(&state, request.headers(), peer_cert.as_ref(), false)
    {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };

    let active_revocations_count = match run_guard_store(&state, &ctx, false, |store, access| {
        store.guard_v1_active_revocations_count(access)
    })
    .await
    {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    let tenant_cfg = state.guard_v1.config.for_tenant(&ctx.tenant.tenant_id);
    let rules = &tenant_cfg.rules;
    let Ok(policy_digest) = rules.policy_digest() else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Calcul du digest de politique impossible.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    };
    let jev_enabled = state.jev.is_some();
    let summary = format!(
        "Politique {} active (10 classes d'effets, Jev {}, {} révocation(s) active(s)).",
        rules.profile.as_str(),
        if jev_enabled {
            format!("borné {}ms", rules.jev_max_timeout_ms)
        } else {
            "désactivé".to_owned()
        },
        active_revocations_count
    );

    let mut resp = GuardPolicySummaryResponseV1 {
        schema_version: CONTRACT_V1.to_owned(),
        policy_version: rules.policy_revision.to_string(),
        policy_revision: rules.policy_revision,
        policy_digest,
        profile: rules.profile.as_str().to_owned(),
        remote_write_supported: false,
        external_admin_url: rules.external_admin_url.clone(),
        summary,
        jev_enabled,
        active_revocations_count,
        checked_at_ms: now_unix_ms(),
        signature_sha256: None,
    };
    if let Some(key) = &tenant_cfg.hmac_key
        && resp.sign_hmac(key).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de signature HMAC policy summary.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }
    ok_json_response(&resp, ctx.contract, ctx.request_id_header.as_deref())
}

async fn get_audit_reference(
    State(state): State<GatewayState>,
    Path(audit_ref): Path<String>,
    request: Request,
) -> Response {
    let peer_cert = request.extensions().get::<PeerClientCert>().cloned();
    let ctx = match authenticate_guard_request(&state, request.headers(), peer_cert.as_ref(), false)
    {
        Ok(ctx) => ctx,
        Err(resp) => return *resp,
    };

    if !is_valid_path_token(&audit_ref, 256) {
        return error_response(
            StatusCode::BAD_REQUEST,
            GuardErrorCodeV1::InvalidRequest,
            "Référence d'audit audit_ref invalide.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }

    let lookup_ref = audit_ref.clone();
    let lookup = match run_guard_store(&state, &ctx, false, move |store, access| {
        store.guard_v1_get_audit_reference(access, &lookup_ref)
    })
    .await
    {
        Ok(res) => res,
        Err(resp) => return *resp,
    };

    let now_ms = now_unix_ms();
    let mut resp = match lookup {
        GuardAuditLookup::NotFound => {
            return error_response(
                StatusCode::NOT_FOUND,
                GuardErrorCodeV1::NotFound,
                "Référence d'audit introuvable pour ce tenant.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
                None,
                None,
            );
        }
        GuardAuditLookup::IntegrityError => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                GuardErrorCodeV1::AuditIntegrityError,
                "Incohérence détectée dans la chaîne d'audit SQLite.",
                false,
                None,
                ctx.contract,
                ctx.request_id_header.as_deref(),
                None,
                None,
                None,
            );
        }
        GuardAuditLookup::Evaluate(ev) => {
            let status = if ev.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                "expired"
            } else {
                "committed"
            };
            GuardAuditReferenceResponseV1 {
                schema_version: CONTRACT_V1.to_owned(),
                audit_id: format!("audit:{}:seq:{}", ctx.tenant.tenant_id, ev.audit_seq),
                kind: "evaluate".to_owned(),
                status: status.to_owned(),
                observed_at_ms: ev.observed_at_ms,
                audit_seq: ev.audit_seq,
                audit_hash: format_audit_hash(&ev.audit_hash),
                request_id: ev.request_id,
                evaluation_id: Some(ev.evaluation_id),
                revocation_id: None,
                request_hash: ev.request_hash,
                decision: Some(ev.decision),
                reason_code: Some(ev.reason_code),
                policy_version: Some(ev.policy_version),
                expires_at_ms: ev.expires_at_ms,
                signature_sha256: None,
            }
        }
        GuardAuditLookup::Revocation(rev) => GuardAuditReferenceResponseV1 {
            schema_version: CONTRACT_V1.to_owned(),
            audit_id: format!("audit:{}:seq:{}", ctx.tenant.tenant_id, rev.audit_seq),
            kind: "revocation".to_owned(),
            status: "committed".to_owned(),
            observed_at_ms: rev.revoked_at_ms,
            audit_seq: rev.audit_seq,
            audit_hash: format_audit_hash(&rev.audit_hash),
            request_id: rev.request_id,
            evaluation_id: None,
            revocation_id: Some(rev.revocation_id),
            request_hash: rev.request_hash,
            decision: None,
            reason_code: None,
            policy_version: None,
            expires_at_ms: None,
            signature_sha256: None,
        },
    };

    let tenant_cfg = state.guard_v1.config.for_tenant(&ctx.tenant.tenant_id);
    if let Some(key) = &tenant_cfg.hmac_key
        && resp.sign_hmac(key).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            GuardErrorCodeV1::InternalError,
            "Échec de signature HMAC audit reference.",
            false,
            None,
            ctx.contract,
            ctx.request_id_header.as_deref(),
            None,
            None,
            None,
        );
    }
    ok_json_response(&resp, ctx.contract, ctx.request_id_header.as_deref())
}
