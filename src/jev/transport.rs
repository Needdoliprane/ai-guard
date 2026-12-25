use super::{
    BackendFailure, DiagnosticHop, JevError, JevTrust, TransportDiagnostic, TransportKind,
    TransportPhase,
};
use crate::secret_reload::{HotSecretFile, SecretFilePolicy};
use serde_json::Value;
use std::{fmt, io::Write, path::Path, sync::Arc};
use zeroize::Zeroizing;

pub(super) const MAX_BODY: usize = 65_536;

#[derive(Clone)]
enum TransportKey {
    Static(Zeroizing<String>),
    HotFile(Arc<HotSecretFile<Zeroizing<String>>>),
}

impl fmt::Debug for TransportKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(_) => f.write_str("TransportKey::Static(<redacted>)"),
            Self::HotFile(hot) => f.debug_tuple("TransportKey::HotFile").field(hot).finish(),
        }
    }
}

impl TransportKey {
    fn current(&self) -> Zeroizing<String> {
        match self {
            Self::Static(key) => key.clone(),
            Self::HotFile(hot) => (*hot.get()).clone(),
        }
    }

    fn reload_now(&self) -> anyhow::Result<bool> {
        match self {
            Self::Static(_) => Ok(false),
            Self::HotFile(hot) => hot.reload_now(),
        }
    }
}

fn validate_jev_key_str(key: &str) -> bool {
    (4..=4096).contains(&key.len())
        && !key.chars().any(char::is_control)
        && !key.chars().any(char::is_whitespace)
}

#[derive(Clone)]
pub(super) struct JsonTransport {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    key: Option<TransportKey>,
    local_http: bool,
    trust: JevTrust,
    timeout_seconds: u64,
}

impl fmt::Debug for JsonTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonTransport")
            .field("endpoint", &self.endpoint.as_str())
            .field("key", &self.key)
            .field("local_http", &self.local_http)
            .field("timeout_seconds", &self.timeout_seconds)
            .finish()
    }
}
pub fn validate_transport_configuration(
    endpoint: &str,
    allow_local_http: bool,
    trust: &JevTrust,
) -> Result<(), JevError> {
    validate_endpoint(endpoint, allow_local_http, trust).map(|_| ())
}
fn validate_endpoint(
    endpoint: &str,
    local_http: bool,
    trust: &JevTrust,
) -> Result<reqwest::Url, JevError> {
    if endpoint.len() > 4096 || ((trust.is_explicit() || trust.has_client_identity()) && local_http)
    {
        return Err(JevError::InvalidConfiguration);
    }
    let endpoint = reqwest::Url::parse(endpoint).map_err(|_| JevError::InvalidConfiguration)?;
    let loopback = endpoint.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    });
    if endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
        || !(endpoint.scheme() == "https"
            || (local_http
                && endpoint.scheme() == "http"
                && loopback
                && !trust.is_explicit()
                && !trust.has_client_identity()))
    {
        return Err(JevError::InvalidConfiguration);
    }
    Ok(endpoint)
}
impl JsonTransport {
    pub(super) fn new(
        endpoint: &str,
        key: Option<String>,
        local_http: bool,
        trust: JevTrust,
        timeout_seconds: u64,
    ) -> Result<Self, JevError> {
        let key = key.map(|value| value.trim().to_owned());
        if key.as_ref().is_some_and(|key| {
            key.len() < 4 || key.len() > 4096 || key.chars().any(char::is_control)
        }) {
            return Err(JevError::InvalidConfiguration);
        }
        Self::build(
            endpoint,
            key.map(|k| TransportKey::Static(Zeroizing::new(k))),
            local_http,
            trust,
            timeout_seconds,
        )
    }

    pub(super) fn new_with_key_file(
        endpoint: &str,
        key_file: &Path,
        policy: SecretFilePolicy,
        local_http: bool,
        trust: JevTrust,
        timeout_seconds: u64,
    ) -> Result<Self, JevError> {
        let hot = HotSecretFile::open("jev-api-key", key_file, 4096, policy, |bytes| {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| anyhow::anyhow!("Jev key file must be UTF-8"))?;
            let trimmed = text
                .strip_suffix("\r\n")
                .or_else(|| text.strip_suffix('\n'))
                .unwrap_or(text)
                .trim();
            anyhow::ensure!(
                validate_jev_key_str(trimmed),
                "Jev key file is empty or invalid"
            );
            Ok(Zeroizing::new(trimmed.to_owned()))
        })
        .map_err(|_| JevError::InvalidConfiguration)?;
        Self::build(
            endpoint,
            Some(TransportKey::HotFile(Arc::new(hot))),
            local_http,
            trust,
            timeout_seconds,
        )
    }

    fn build(
        endpoint: &str,
        key: Option<TransportKey>,
        local_http: bool,
        trust: JevTrust,
        timeout_seconds: u64,
    ) -> Result<Self, JevError> {
        let endpoint = validate_endpoint(endpoint, local_http, &trust)?;
        let client = trust
            .apply_to_client(
                reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(timeout_seconds))
                    .connect_timeout(std::time::Duration::from_secs(2))
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .no_proxy(),
            )?
            .build()
            .map_err(|_| JevError::InvalidConfiguration)?;
        Ok(Self {
            client,
            endpoint,
            key,
            local_http,
            trust,
            timeout_seconds,
        })
    }
    pub(super) fn configuration(&self) -> Value {
        serde_json::json!({
            "endpoint": self.endpoint.as_str(), "credential_present": self.key.is_some(),
            "allow_loopback_http": self.local_http, "timeout_seconds": self.timeout_seconds,
            "connect_timeout_seconds": 2, "request_bytes": MAX_BODY, "response_bytes": MAX_BODY,
            "trust":self.trust.configuration(), "automatic_retry":false
        })
    }
    pub(super) fn key(&self) -> Option<Zeroizing<String>> {
        self.key.as_ref().map(TransportKey::current)
    }

    pub(super) fn reload_key(&self) -> anyhow::Result<bool> {
        match &self.key {
            Some(key) => key.reload_now(),
            None => Ok(false),
        }
    }

    pub(super) async fn post(&self, body: &Value) -> Result<Vec<u8>, BackendFailure> {
        self.post_inner(body, None).await
    }

    pub(super) async fn post_with_timeout(
        &self,
        body: &Value,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>, BackendFailure> {
        self.post_inner(body, Some(timeout)).await
    }

    async fn post_inner(
        &self,
        body: &Value,
        timeout_override: Option<std::time::Duration>,
    ) -> Result<Vec<u8>, BackendFailure> {
        let bytes = bounded_json(body)?;
        let mut request = self
            .client
            .post(self.endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes);
        if let Some(limit) = timeout_override {
            request = request.timeout(limit);
        }
        if let Some(key) = self.key() {
            request = request.bearer_auth(key.as_str());
        }
        let exchange = async {
            let mut response = request
                .send()
                .await
                .map_err(|error| transport_failure(&error, TransportPhase::Send, None))?;
            let status = response.status();
            if !response.status().is_success() {
                return Err(BackendFailure {
                    error: JevError::TransportUnavailable,
                    diagnostic: Some(TransportDiagnostic {
                        hop: DiagnosticHop::ConfiguredEndpoint,
                        phase: TransportPhase::Send,
                        kind: TransportKind::HttpStatus,
                        http_status: Some(status.as_u16()),
                    }),
                });
            }
            if response
                .content_length()
                .is_some_and(|bytes| bytes > MAX_BODY as u64)
            {
                return Err(JevError::ResponseTooLarge.into());
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|error| {
                transport_failure(&error, TransportPhase::ResponseBody, Some(status.as_u16()))
            })? {
                if bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|length| length > MAX_BODY)
                {
                    return Err(JevError::ResponseTooLarge.into());
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(bytes)
        };
        if let Some(limit) = timeout_override {
            tokio::time::timeout(limit, exchange)
                .await
                .map_err(|_| BackendFailure {
                    error: JevError::TransportUnavailable,
                    diagnostic: Some(TransportDiagnostic {
                        hop: DiagnosticHop::ConfiguredEndpoint,
                        phase: TransportPhase::Send,
                        kind: TransportKind::Timeout,
                        http_status: None,
                    }),
                })?
        } else {
            exchange.await
        }
    }
}

fn transport_failure(
    error: &reqwest::Error,
    phase: TransportPhase,
    http_status: Option<u16>,
) -> BackendFailure {
    let kind = if error.is_timeout() {
        TransportKind::Timeout
    } else if error.is_connect() {
        TransportKind::ConnectionError
    } else {
        TransportKind::TransportError
    };
    BackendFailure {
        error: JevError::TransportUnavailable,
        diagnostic: Some(TransportDiagnostic {
            hop: DiagnosticHop::ConfiguredEndpoint,
            phase,
            kind,
            http_status,
        }),
    }
}

pub(super) fn bounded_json(value: &impl serde::Serialize) -> Result<Vec<u8>, JevError> {
    struct Bounded(Vec<u8>);
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self
                .0
                .len()
                .checked_add(bytes.len())
                .is_none_or(|length| length > MAX_BODY)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "bounded JSON exceeded",
                ));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Bounded(Vec::new());
    serde_json::to_writer(&mut writer, value).map_err(|_| JevError::RequestTooLarge)?;
    Ok(writer.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn serialized_byte_limit_includes_json_framing_and_escaping() {
        assert_eq!(
            bounded_json(&"x".repeat(MAX_BODY - 2)).unwrap().len(),
            MAX_BODY
        );
        assert_eq!(
            bounded_json(&"x".repeat(MAX_BODY - 1)),
            Err(JevError::RequestTooLarge)
        );
        assert_eq!(
            bounded_json(&"\n".repeat(MAX_BODY / 2)),
            Err(JevError::RequestTooLarge)
        );
    }
}
