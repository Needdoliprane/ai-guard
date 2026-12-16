use super::admission::{journal::AdmissionJournal, permission::FreshKubernetesCreatePermission};
use super::{
    Authentication, BeforeKubernetesPreflightGuard, KubernetesAuthorityV1, KubernetesCredentials,
    KubernetesError, KubernetesPreflightTargetV1, KubernetesResult, MissionRequestPurpose,
};
use reqwest::{
    Client,
    header::{AUTHORIZATION, HeaderMap, HeaderValue},
};
use serde::de::DeserializeOwned;
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::sync::Semaphore;

#[path = "prerequisites_transport.rs"]
mod prerequisites;
#[path = "session_transport.rs"]
mod session;
pub(super) use session::{CreatedClaimResponseV2, CreatedSessionResponseV2};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_PREFLIGHT_REQUEST_BYTES: usize = 64 * 1024;
const MAX_CREATE_REQUEST_BYTES: usize = 32 * 1024;
const MAX_DELETE_REQUEST_BYTES: usize = 4 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const AIFM_READ_PERMIT_SLOTS: usize = 8;
const AIFM_MUTATION_PERMIT_SLOTS: usize = 8;
const PERMIT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) struct Transport {
    client: Client,
    endpoint: String,
    credentials: KubernetesCredentials,
    permits: Semaphore,
    /// Independent permit pool for AIFM read/observation GET requests so read
    /// polling bursts can never starve mutation or submission preflight paths.
    read_permits: Arc<Semaphore>,
    /// Independent permit pool for AIFM POST/DELETE mutations and submission
    /// preflight checks (`RuntimeClass` / `NetworkPolicy`).
    mutation_permits: Arc<Semaphore>,
    /// Slots of concurrent streaming/preamble attach attempts. They are separate
    /// from `permits`, so an open attach never takes an inspection request slot.
    attach_permits: Arc<Semaphore>,
    max_attach_slots: usize,
}
/// The outer Result is reserved for refusals before HTTP initiation. Once the
/// consumed guard has admitted initiation, every failure is an uncertain effect.
// Closed held-CREATE transport target; production wiring pending.
#[allow(dead_code)]
pub(super) enum HeldCreateResponse {
    Complete(Vec<u8>),
    Uncertain(KubernetesError),
}
impl Transport {
    #[cfg(all(test, unix))]
    pub(super) fn close_test_observation_pool(&self) {
        self.read_permits.close();
    }

    pub(super) fn new(
        binding: &KubernetesAuthorityV1,
        credentials: KubernetesCredentials,
    ) -> KubernetesResult<Self> {
        Self::new_with_attach_limit(
            binding,
            credentials,
            super::session_attach::DEFAULT_MAX_CONCURRENT_ATTACH,
        )
    }

    pub(super) fn new_with_attach_limit(
        binding: &KubernetesAuthorityV1,
        credentials: KubernetesCredentials,
        max_attach_slots: usize,
    ) -> KubernetesResult<Self> {
        if !(1..=super::session_attach::MAX_CONFIGURABLE_ATTACH_SLOTS).contains(&max_attach_slots) {
            return Err(KubernetesError::InvalidAuthority);
        }
        credentials.revalidate()?;
        if credentials.ca.digest() != binding.trust_sha256 {
            return Err(KubernetesError::InvalidCredentials);
        }
        let client = build_pinned_client(&credentials)?;
        let inspection_permits = max_attach_slots.clamp(16, 128);
        Ok(Self {
            client,
            endpoint: binding.endpoint.trim_end_matches('/').into(),
            credentials,
            permits: Semaphore::new(inspection_permits),
            read_permits: Arc::new(Semaphore::new(AIFM_READ_PERMIT_SLOTS)),
            mutation_permits: Arc::new(Semaphore::new(AIFM_MUTATION_PERMIT_SLOTS)),
            attach_permits: Arc::new(Semaphore::new(max_attach_slots)),
            max_attach_slots,
        })
    }

    /// OPUS-031 (G7): Submit a Kubernetes `authentication.k8s.io/v1` `TokenReview`
    /// for `token` bound to `audience` over this pinned TLS transport and return
    /// `status.user.extra["authentication.kubernetes.io/pod-uid"][0]` iff
    /// `status.authenticated == true` and `status.audiences` includes `audience`.
    pub(crate) async fn review_web_egress_token(
        &self,
        token: &str,
        audience: &str,
    ) -> KubernetesResult<Option<String>> {
        if token.is_empty()
            || token.len() > 8192
            || audience.is_empty()
            || audience.len() > 256
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
        {
            return Ok(None);
        }
        let payload = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {
                "token": token,
                "audiences": [audience],
            }
        });
        let bytes = serde_json::to_vec(&payload).map_err(|_| KubernetesError::InvalidResponse)?;
        let _permit = Self::acquire_pool_permit(&self.read_permits).await?;
        self.credentials.revalidate()?;
        let response = self
            .client
            .post(format!(
                "{}/apis/authentication.k8s.io/v1/tokenreviews",
                self.endpoint
            ))
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(bytes)
            .send()
            .await
            .map_err(transport_error)?;
        if !matches!(
            response.status(),
            reqwest::StatusCode::OK | reqwest::StatusCode::CREATED
        ) {
            return Err(KubernetesError::ApiRejected(response.status().as_u16()));
        }
        let parsed: TokenReviewResponseV1 = read_response(response).await?;
        Ok(extract_verified_pod_uid(parsed, audience))
    }

    async fn acquire_pool_permit(
        pool: &Arc<Semaphore>,
    ) -> KubernetesResult<tokio::sync::OwnedSemaphorePermit> {
        tokio::time::timeout(PERMIT_ACQUIRE_TIMEOUT, Arc::clone(pool).acquire_owned())
            .await
            .map_err(|_| KubernetesError::Busy)?
            .map_err(|_| KubernetesError::Busy)
    }
    /// All callers use fixed API paths and validated DNS names, never caller URLs.
    pub(super) async fn get<T: DeserializeOwned>(&self, path: &str) -> KubernetesResult<T> {
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| KubernetesError::Busy)?;
        self.credentials.revalidate()?;
        let response = self
            .client
            .get(format!("{}{path}", self.endpoint))
            .header("accept", "application/json")
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(KubernetesError::ApiRejected(response.status().as_u16()));
        }
        read_response(response).await
    }

    /// This method only posts a Pod collection server-side dry-run. The caller
    /// cannot supply a path, query, HTTP method, field manager or raw body.
    pub(super) async fn dry_run_pod<T: DeserializeOwned>(
        &self,
        namespace: &str,
        pod: &serde_json::Value,
        target: &KubernetesPreflightTargetV1,
        guard: Box<dyn BeforeKubernetesPreflightGuard>,
    ) -> KubernetesResult<T> {
        if !super::valid_dns_label(namespace) {
            return Err(KubernetesError::InvalidAuthority);
        }
        let body = serde_json::to_vec(pod).map_err(|_| KubernetesError::InvalidPreflightPlan)?;
        if body.len() > MAX_PREFLIGHT_REQUEST_BYTES {
            return Err(KubernetesError::InvalidPreflightPlan);
        }
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| KubernetesError::Busy)?;
        self.credentials.revalidate()?;
        let request = self
            .client
            .post(format!(
                "{}/api/v1/namespaces/{namespace}/pods?dryRun=All&fieldValidation=Strict",
                self.endpoint
            ))
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(body);
        // No await between this consumed durable-control check and send.
        guard.check_before_dry_run(target)?;
        let response = request.send().await.map_err(transport_error)?;
        if !matches!(
            response.status(),
            reqwest::StatusCode::OK | reqwest::StatusCode::CREATED
        ) {
            return Err(KubernetesError::ApiRejected(response.status().as_u16()));
        }
        read_response(response).await
    }

    /// One fixed retained-CREATE route, exact bytes from a nonserialized permit.
    /// Neither a caller-supplied URL/body nor the dry-run guard can reach it.
    // Closed held-CREATE transport target; production wiring pending.
    #[allow(dead_code)]
    pub(super) async fn create_held_pod(
        &self,
        binding: &KubernetesAuthorityV1,
        permission: FreshKubernetesCreatePermission,
        journal: &AdmissionJournal,
        cancelled: &AtomicBool,
    ) -> KubernetesResult<HeldCreateResponse> {
        binding.validate()?;
        if !super::valid_dns_label(binding.namespace())
            || self.endpoint != binding.endpoint.trim_end_matches('/')
        {
            return Err(KubernetesError::HeldCreateAuthorizationDenied);
        }
        let body = permission.pod_bytes().to_vec();
        if body.len() > MAX_CREATE_REQUEST_BYTES {
            return Err(KubernetesError::HeldCreateAuthorizationDenied);
        }
        let _permit = self
            .permits
            .try_acquire()
            .map_err(|_| KubernetesError::Busy)?;
        self.credentials.revalidate()?;
        let request = self
            .client
            .post(format!(
                "{}/api/v1/namespaces/{}/pods?fieldValidation=Strict",
                self.endpoint,
                binding.namespace()
            ))
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(body.clone())
            .build()
            .map_err(|_| KubernetesError::HeldCreateAuthorizationDenied)?;
        // Request construction and all filesystem work precede the last clock
        // sample in this consumed guard. No await or further check intervenes
        // before initiating the already-built request.
        permission.check_before_create(binding, &body, journal, cancelled, &self.credentials)?;
        let response = match self.client.execute(request).await {
            Ok(response) => response,
            Err(error) => return Ok(HeldCreateResponse::Uncertain(transport_error(error))),
        };
        // 201 is this adapter's confirmation policy, not a claim that the
        // Kubernetes API has no other documented successful status codes.
        if response.status() != reqwest::StatusCode::CREATED {
            return Ok(HeldCreateResponse::Uncertain(KubernetesError::ApiRejected(
                response.status().as_u16(),
            )));
        }
        Ok(match read_response_bytes(response).await {
            Ok(bytes) => HeldCreateResponse::Complete(bytes),
            Err(error) => HeldCreateResponse::Uncertain(error),
        })
    }

    /// Select permits by caller purpose: a GET may be needed to finish a mutation.
    pub(crate) async fn get_json(
        &self,
        path: &str,
        purpose: MissionRequestPurpose,
    ) -> KubernetesResult<(u16, serde_json::Value)> {
        let pool = match purpose {
            MissionRequestPurpose::Observation => &self.read_permits,
            MissionRequestPurpose::Mutation => &self.mutation_permits,
        };
        self.get_json_with_pool(path, pool).await
    }

    async fn get_json_with_pool(
        &self,
        path: &str,
        pool: &Arc<Semaphore>,
    ) -> KubernetesResult<(u16, serde_json::Value)> {
        if !valid_fixed_api_path(path) {
            return Err(KubernetesError::InvalidAuthority);
        }
        let _permit = Self::acquire_pool_permit(pool).await?;
        self.credentials.revalidate()?;
        let response = self
            .client
            .get(format!("{}{path}", self.endpoint))
            .header("accept", "application/json")
            .send()
            .await
            .map_err(transport_error)?;
        let status = response.status().as_u16();
        if status == reqwest::StatusCode::NOT_FOUND.as_u16() {
            let _ = read_response_bytes(response).await;
            return Ok((status, serde_json::Value::Null));
        }
        if status != reqwest::StatusCode::OK.as_u16() {
            return Err(KubernetesError::ApiRejected(status));
        }
        let bytes = read_response_bytes(response).await?;
        let value =
            crate::json::decode_unique(&bytes, 64).map_err(|_| KubernetesError::InvalidResponse)?;
        Ok((status, value))
    }

    /// Bounded JSON POST for fixed Kubernetes control-plane paths (uses `mutation_permits`).
    /// Returns `(200|201|202, Value)` or `(409, Value::Null)`; rejects other statuses.
    pub(crate) async fn post_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> KubernetesResult<(u16, serde_json::Value)> {
        if !valid_fixed_api_path(path) {
            return Err(KubernetesError::InvalidAuthority);
        }
        let bytes = serde_json::to_vec(body).map_err(|_| KubernetesError::InvalidResponse)?;
        if bytes.is_empty() || bytes.len() > MAX_PREFLIGHT_REQUEST_BYTES {
            return Err(KubernetesError::InvalidResponse);
        }
        let _permit = Self::acquire_pool_permit(&self.mutation_permits).await?;
        self.credentials.revalidate()?;
        let response = self
            .client
            .post(format!("{}{path}", self.endpoint))
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(bytes)
            .send()
            .await
            .map_err(transport_error)?;
        let status = response.status().as_u16();
        if status == reqwest::StatusCode::CONFLICT.as_u16() {
            let _ = read_response_bytes(response).await;
            return Ok((status, serde_json::Value::Null));
        }
        if !matches!(
            response.status(),
            reqwest::StatusCode::OK | reqwest::StatusCode::CREATED | reqwest::StatusCode::ACCEPTED
        ) {
            return Err(KubernetesError::ApiRejected(status));
        }
        let response_bytes = read_response_bytes(response).await?;
        let value = crate::json::decode_unique(&response_bytes, 64)
            .map_err(|_| KubernetesError::InvalidResponse)?;
        Ok((status, value))
    }

    /// Bounded JSON PUT for optimistic-concurrency Kubernetes control-plane updates
    /// (e.g. `coordination.k8s.io/v1` `Lease` renewal/acquisition, uses `mutation_permits`).
    /// Returns `(200|201|202, Value)` or `(404|409, Value::Null)`; rejects other statuses.
    pub(crate) async fn put_json(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> KubernetesResult<(u16, serde_json::Value)> {
        if !valid_fixed_api_path(path) {
            return Err(KubernetesError::InvalidAuthority);
        }
        let bytes = serde_json::to_vec(body).map_err(|_| KubernetesError::InvalidResponse)?;
        if bytes.is_empty() || bytes.len() > MAX_PREFLIGHT_REQUEST_BYTES {
            return Err(KubernetesError::InvalidResponse);
        }
        let _permit = Self::acquire_pool_permit(&self.mutation_permits).await?;
        self.credentials.revalidate()?;
        let response = self
            .client
            .put(format!("{}{path}", self.endpoint))
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(bytes)
            .send()
            .await
            .map_err(transport_error)?;
        let status = response.status().as_u16();
        if matches!(
            response.status(),
            reqwest::StatusCode::CONFLICT | reqwest::StatusCode::NOT_FOUND
        ) {
            let _ = read_response_bytes(response).await;
            return Ok((status, serde_json::Value::Null));
        }
        if !matches!(
            response.status(),
            reqwest::StatusCode::OK | reqwest::StatusCode::CREATED | reqwest::StatusCode::ACCEPTED
        ) {
            return Err(KubernetesError::ApiRejected(status));
        }
        let response_bytes = read_response_bytes(response).await?;
        let value = crate::json::decode_unique(&response_bytes, 64)
            .map_err(|_| KubernetesError::InvalidResponse)?;
        Ok((status, value))
    }

    /// Bounded JSON DELETE with preconditions body for fixed Kubernetes paths (uses `mutation_permits`).
    /// Returns `200|202|404|409|412`; rejects other statuses.
    pub(crate) async fn delete_json_with_body(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> KubernetesResult<u16> {
        if !valid_fixed_api_path(path) {
            return Err(KubernetesError::InvalidAuthority);
        }
        let bytes = serde_json::to_vec(body).map_err(|_| KubernetesError::InvalidResponse)?;
        if bytes.is_empty() || bytes.len() > MAX_DELETE_REQUEST_BYTES {
            return Err(KubernetesError::InvalidResponse);
        }
        let _permit = Self::acquire_pool_permit(&self.mutation_permits).await?;
        self.credentials.revalidate()?;
        let response = self
            .client
            .delete(format!("{}{path}", self.endpoint))
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(bytes)
            .send()
            .await
            .map_err(transport_error)?;
        let status = response.status().as_u16();
        if matches!(status, 200 | 202 | 404 | 409 | 412) {
            let _ = read_response_bytes(response).await;
            Ok(status)
        } else {
            Err(KubernetesError::ApiRejected(status))
        }
    }
}

fn valid_fixed_api_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 512
        && !path.contains("..")
        && !path.contains('\0')
        && !path.chars().any(char::is_whitespace)
        && !path.chars().any(char::is_control)
}

async fn read_response<T: DeserializeOwned>(response: reqwest::Response) -> KubernetesResult<T> {
    let bytes = read_response_bytes(response).await?;
    serde_json::from_slice(&bytes).map_err(|_| KubernetesError::InvalidResponse)
}
async fn read_response_bytes(response: reqwest::Response) -> KubernetesResult<Vec<u8>> {
    read_response_bytes_limited(response, MAX_RESPONSE_BYTES).await
}
async fn read_response_bytes_limited(
    mut response: reqwest::Response,
    maximum: usize,
) -> KubernetesResult<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > maximum as u64)
    {
        return Err(KubernetesError::ResponseTooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if chunk.len() > maximum.saturating_sub(bytes.len()) {
            return Err(KubernetesError::ResponseTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
fn transport_error(error: reqwest::Error) -> KubernetesError {
    if error.is_timeout() {
        KubernetesError::Timeout
    } else {
        KubernetesError::TransportUnavailable
    }
}

fn build_pinned_client(credentials: &KubernetesCredentials) -> KubernetesResult<Client> {
    let certificates = crate::tls::certificates(credentials.ca.bytes())
        .map_err(|_| KubernetesError::InvalidCredentials)?;
    let mut builder = Client::builder()
        .https_only(true)
        .tls_built_in_root_certs(false)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(3))
        .timeout(REQUEST_TIMEOUT)
        .pool_max_idle_per_host(0);
    for certificate in certificates {
        builder = builder.add_root_certificate(
            reqwest::Certificate::from_der(certificate.as_ref())
                .map_err(|_| KubernetesError::InvalidCredentials)?,
        );
    }
    let mut headers = HeaderMap::new();
    match &credentials.authentication {
        Authentication::Bearer(token) => {
            let bytes = token.bytes();
            if !(32..=8192).contains(&bytes.len())
                || !bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(byte))
            {
                return Err(KubernetesError::InvalidCredentials);
            }
            let token =
                std::str::from_utf8(bytes).map_err(|_| KubernetesError::InvalidCredentials)?;
            let mut header = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| KubernetesError::InvalidCredentials)?;
            header.set_sensitive(true);
            headers.insert(AUTHORIZATION, header);
        }
        Authentication::MutualTls { certificate, key } => {
            // Reuse strict PEM/key matching validation, not a permissive PEM scanner.
            crate::tls::ServerIdentity::from_pem(certificate.bytes(), key.bytes())
                .map_err(|_| KubernetesError::InvalidCredentials)?;
            let mut pem = certificate.bytes().to_vec();
            pem.push(b'\n');
            pem.extend_from_slice(key.bytes());
            builder = builder.identity(
                reqwest::Identity::from_pem(&pem)
                    .map_err(|_| KubernetesError::InvalidCredentials)?,
            );
        }
    }
    builder
        .default_headers(headers)
        .build()
        .map_err(|_| KubernetesError::InvalidCredentials)
}

/// OPUS-031 (G7): Dedicated pinned-TLS TokenReview client for the web-egress-mediator Pod
/// using the exact same HTTPS/CA/Bearer hardening as `Transport`.
pub(crate) struct StandaloneTokenReviewTransport {
    client: Client,
    endpoint: String,
    permits: Semaphore,
}

impl StandaloneTokenReviewTransport {
    pub(crate) fn new(endpoint: &str, ca_pem: &[u8], bearer_token: &str) -> KubernetesResult<Self> {
        let url = reqwest::Url::parse(endpoint).map_err(|_| KubernetesError::InvalidAuthority)?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(KubernetesError::InvalidAuthority);
        }
        let token = bearer_token.trim();
        if !(32..=8192).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
        {
            return Err(KubernetesError::InvalidCredentials);
        }
        let certificates =
            crate::tls::certificates(ca_pem).map_err(|_| KubernetesError::InvalidCredentials)?;
        let mut builder = Client::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(3))
            .timeout(REQUEST_TIMEOUT)
            .pool_max_idle_per_host(0);
        for certificate in certificates {
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_der(certificate.as_ref())
                    .map_err(|_| KubernetesError::InvalidCredentials)?,
            );
        }
        let mut headers = HeaderMap::new();
        let mut header = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| KubernetesError::InvalidCredentials)?;
        header.set_sensitive(true);
        headers.insert(AUTHORIZATION, header);
        let client = builder
            .default_headers(headers)
            .build()
            .map_err(|_| KubernetesError::InvalidCredentials)?;
        Ok(Self {
            client,
            endpoint: endpoint.trim_end_matches('/').into(),
            permits: Semaphore::new(16),
        })
    }

    pub(crate) async fn review_web_egress_token(
        &self,
        token: &str,
        audience: &str,
    ) -> KubernetesResult<Option<String>> {
        if token.is_empty()
            || token.len() > 8192
            || audience.is_empty()
            || audience.len() > 256
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
        {
            return Ok(None);
        }
        let payload = serde_json::json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {
                "token": token,
                "audiences": [audience],
            }
        });
        let bytes = serde_json::to_vec(&payload).map_err(|_| KubernetesError::InvalidResponse)?;
        let _permit = tokio::time::timeout(PERMIT_ACQUIRE_TIMEOUT, self.permits.acquire())
            .await
            .map_err(|_| KubernetesError::Busy)?
            .map_err(|_| KubernetesError::Busy)?;
        let response = self
            .client
            .post(format!(
                "{}/apis/authentication.k8s.io/v1/tokenreviews",
                self.endpoint
            ))
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(bytes)
            .send()
            .await
            .map_err(transport_error)?;
        if !matches!(
            response.status(),
            reqwest::StatusCode::OK | reqwest::StatusCode::CREATED
        ) {
            return Err(KubernetesError::ApiRejected(response.status().as_u16()));
        }
        let parsed: TokenReviewResponseV1 = read_response(response).await?;
        Ok(extract_verified_pod_uid(parsed, audience))
    }
}

#[derive(serde::Deserialize)]
struct TokenReviewResponseV1 {
    #[serde(default)]
    status: Option<TokenReviewStatusV1>,
}

#[derive(serde::Deserialize)]
struct TokenReviewStatusV1 {
    #[serde(default)]
    authenticated: Option<bool>,
    #[serde(default)]
    audiences: Vec<String>,
    #[serde(default)]
    user: Option<TokenReviewUserV1>,
}

#[derive(serde::Deserialize)]
struct TokenReviewUserV1 {
    #[serde(default)]
    extra: std::collections::BTreeMap<String, Vec<String>>,
}

fn extract_verified_pod_uid(
    response: TokenReviewResponseV1,
    expected_audience: &str,
) -> Option<String> {
    let status = response.status?;
    if status.authenticated != Some(true) {
        return None;
    }
    if !status.audiences.iter().any(|aud| aud == expected_audience) {
        return None;
    }
    let user = status.user?;
    let uid = user
        .extra
        .get("authentication.kubernetes.io/pod-uid")?
        .first()?
        .trim();
    if uid.is_empty() || uid.len() > 128 {
        return None;
    }
    Some(uid.to_string())
}

#[cfg(all(test, unix))]
mod token_review_tests {
    use super::*;
    use crate::control_fs::PrivateFile;
    use crate::runtime::kubernetes::session_test_peer::{PeerReply, SessionTestPeer};
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use uuid::Uuid;

    #[tokio::test]
    async fn opus_031_g7_token_review_extracts_pod_uid_and_rejects_unauthenticated_or_wrong_audience()
     {
        let peer = SessionTestPeer::start().await;
        let root = peer.ca().parent().unwrap();
        let token_path = root.join("k8s-sa-token");
        fs::write(&token_path, "k8s-sa-token-012345678901234567890123456789").unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

        let ca = PrivateFile::open(peer.ca(), 64 * 1024).unwrap();
        let binding = KubernetesAuthorityV1::new(
            Uuid::new_v4(),
            peer.endpoint(),
            &Uuid::new_v4().to_string(),
            "ai-guard",
            &Uuid::new_v4().to_string(),
            ca.digest(),
        )
        .unwrap();
        let transport = Transport::new(
            &binding,
            KubernetesCredentials::bearer(ca, PrivateFile::open(&token_path, 8192).unwrap()),
        )
        .unwrap();

        peer.respond(|request| {
            if request.method() != "POST"
                || request.target() != "/apis/authentication.k8s.io/v1/tokenreviews"
            {
                return PeerReply::json(404, &json!({"message": "not found"}));
            }
            let body: serde_json::Value = serde_json::from_slice(request.body()).unwrap();
            let tok = body["spec"]["token"].as_str().unwrap_or("");
            match tok {
                "worker-jwt-valid" => PeerReply::json(
                    201,
                    &json!({
                        "apiVersion": "authentication.k8s.io/v1",
                        "kind": "TokenReview",
                        "status": {
                            "authenticated": true,
                            "audiences": ["ai-guard-web-egress"],
                            "user": {
                                "username": "system:serviceaccount:ai-guard:default",
                                "extra": {
                                    "authentication.kubernetes.io/pod-uid": ["pod-uid-g7-1234"]
                                }
                            }
                        }
                    }),
                ),
                "worker-jwt-wrong-audience" => PeerReply::json(
                    201,
                    &json!({
                        "apiVersion": "authentication.k8s.io/v1",
                        "kind": "TokenReview",
                        "status": {
                            "authenticated": true,
                            "audiences": ["aifm-c12"],
                            "user": {
                                "extra": {
                                    "authentication.kubernetes.io/pod-uid": ["pod-uid-g7-1234"]
                                }
                            }
                        }
                    }),
                ),
                _ => PeerReply::json(
                    201,
                    &json!({
                        "apiVersion": "authentication.k8s.io/v1",
                        "kind": "TokenReview",
                        "status": { "authenticated": false }
                    }),
                ),
            }
        });

        let ok = transport
            .review_web_egress_token("worker-jwt-valid", "ai-guard-web-egress")
            .await
            .unwrap();
        assert_eq!(ok.as_deref(), Some("pod-uid-g7-1234"));

        let wrong_aud = transport
            .review_web_egress_token("worker-jwt-wrong-audience", "ai-guard-web-egress")
            .await
            .unwrap();
        assert_eq!(wrong_aud, None, "wrong audience must return None");

        let unauth = transport
            .review_web_egress_token("worker-jwt-revoked", "ai-guard-web-egress")
            .await
            .unwrap();
        assert_eq!(unauth, None, "authenticated=false must return None");
    }
}
