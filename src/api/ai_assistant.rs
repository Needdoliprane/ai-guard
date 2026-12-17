//! Opt-in safe AI policy assistant client (OpenAI-compatible / local Ollama).
//!
//! Security invariants:
//! - Strictly opt-in (`--ai-assistant-url` / `AI_GUARD_AI_ASSISTANT_URL`).
//! - Zero-Secret: every outbound context is redacted and scanned before any network I/O;
//!   any configured API key is zeroized on drop and registered in the gateway `Redactor`.
//! - Anti-SSRF & TLS strict: plain HTTP is refused unless `allow_local_http` is explicitly
//!   set for a loopback address with no custom CA bundle; cloud metadata hosts and link-local
//!   addresses are refused unconditionally; redirects and ambient proxies are disabled.
//! - Zero silent auto-apply: returns a bounded, closed proposal that is ALWAYS re-validated
//!   server-side by the real Rust egress/SSRF validator before reaching the caller.

use crate::{
    guard_v1::wire::{check_document_text, check_no_sensitive_text},
    jev::JevTrust,
    redaction::Redactor,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{net::IpAddr, time::Duration};
use zeroize::Zeroize as _;

pub const DEFAULT_AI_ASSISTANT_TIMEOUT_SECONDS: u64 = 6;
// Matches `MAX_LOCAL_JEV_TIMEOUT_SECONDS` (12s), staying strictly inside the 15s
// dashboard unary proxy and ingress header timeouts while leaving headroom for
// CPU-only local/internal OpenAI-compatible models.
pub const MAX_AI_ASSISTANT_TIMEOUT_SECONDS: u64 = 12;
const MAX_REQUEST_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BYTES: usize = 32 * 1024;
const MAX_PROPOSED_DESTINATIONS: usize = 64;

const SYSTEM_PROMPT: &str = "You are a read-only security policy explanation assistant for ai-guard. \
Explain the supplied policy error or denial in clear human language (French and English) without internal jargon. \
Keep each explanation concise (1-2 short sentences). \
Propose only safe, exact public DNS destinations (never IP literals, never localhost, never private networks, never cloud metadata, never wildcards). \
Never request or output secrets. \
Return strictly one JSON object with keys: explanation_fr (string), explanation_en (string), \
proposed_destinations (array of {host, port, protocol}), recommended_ttl_hours (optional integer 1..168).";

#[derive(Clone)]
pub struct AiAssistantConfig {
    pub endpoint: String,
    pub model: String,
    pub api_key: Option<String>,
    pub allow_local_http: bool,
    pub trust: JevTrust,
    pub timeout_seconds: u64,
}

impl Drop for AiAssistantConfig {
    fn drop(&mut self) {
        if let Some(key) = &mut self.api_key {
            key.zeroize();
        }
    }
}

#[derive(Clone)]
pub struct AiAssistantClient {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    model: String,
    api_key: Option<String>,
    provider_kind: &'static str,
    timeout: Duration,
    disable_thinking: bool,
}

impl Drop for AiAssistantClient {
    fn drop(&mut self) {
        if let Some(key) = &mut self.api_key {
            key.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiProposedDestination {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_https_protocol")]
    pub protocol: String,
}

fn default_https_protocol() -> String {
    "https".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiAssistantProposal {
    pub explanation_fr: String,
    pub explanation_en: String,
    pub proposed_destinations: Vec<AiProposedDestination>,
    pub recommended_ttl_hours: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiAssistantError {
    SecretRejected,
    RequestTooLarge,
    Unavailable,
    InvalidResponse,
}

#[derive(Deserialize)]
struct ChatEnvelope {
    choices: Vec<ChatChoice>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatMessage,
}

#[derive(Deserialize)]
struct ChatMessage {
    role: String,
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Value>,
    #[serde(default)]
    function_call: Option<Value>,
    #[serde(default)]
    refusal: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAiProposal {
    explanation_fr: String,
    explanation_en: String,
    #[serde(default)]
    proposed_destinations: Vec<AiProposedDestination>,
    #[serde(default)]
    recommended_ttl_hours: Option<u32>,
}

fn is_forbidden_metadata_or_link_local(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata.google.internal" | "metadata.goog" | "instance-data"
    ) {
        return true;
    }
    let bare = lower.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                return a == 0 || (a == 169 && b == 254) || a >= 224;
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    let [a, b, _, _] = v4.octets();
                    if a == 0 || (a == 169 && b == 254) || a >= 224 {
                        return true;
                    }
                }
                let [a, _, _, _, _, _, _, _] = v6.segments();
                if (a & 0xffc0) == 0xfe80 || v6.is_unspecified() || v6.is_multicast() {
                    return true;
                }
            }
        }
    }
    false
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" {
        return true;
    }
    lower
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

impl AiAssistantClient {
    pub fn new(config: AiAssistantConfig) -> Result<Self> {
        ensure!(
            (1..=MAX_AI_ASSISTANT_TIMEOUT_SECONDS).contains(&config.timeout_seconds),
            "AI assistant timeout must be between 1 and {MAX_AI_ASSISTANT_TIMEOUT_SECONDS} seconds"
        );
        ensure!(
            !config.model.trim().is_empty()
                && config.model.len() <= 128
                && !config.model.chars().any(char::is_control),
            "AI assistant model identifier is invalid"
        );
        ensure!(
            config.endpoint.len() <= 4096,
            "AI assistant URL exceeds maximum allowed length"
        );
        ensure!(
            !((config.trust.is_explicit() || config.trust.has_client_identity())
                && config.allow_local_http),
            "AI assistant cannot combine a custom TLS CA bundle or mTLS client identity with plain HTTP"
        );
        let endpoint =
            reqwest::Url::parse(&config.endpoint).context("AI assistant URL is not a valid URL")?;
        let host = endpoint
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("AI assistant URL requires a host"))?;
        ensure!(
            endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "AI assistant URL must not contain userinfo, query, or fragment"
        );
        ensure!(
            !is_forbidden_metadata_or_link_local(host),
            "AI assistant URL targets a forbidden metadata or link-local address"
        );
        let loopback = is_loopback_host(host);
        let scheme_ok = endpoint.scheme() == "https"
            || (config.allow_local_http
                && endpoint.scheme() == "http"
                && loopback
                && !config.trust.is_explicit()
                && !config.trust.has_client_identity());
        ensure!(
            scheme_ok,
            "AI assistant URL requires https:// (plain http:// is allowed only for loopback with explicit --ai-assistant-allow-local-http)"
        );
        let bare = host.trim_matches(['[', ']']);
        if !loopback
            && let Ok(ip) = bare.parse::<IpAddr>()
            && !crate::egress::policy::public_candidate(ip)
        {
            ensure!(
                config.trust.is_explicit() && endpoint.scheme() == "https",
                "AI assistant URL targets a non-public IP without an explicit internal HTTPS CA bundle"
            );
        }
        let api_key = config
            .api_key
            .as_deref()
            .map(|raw| raw.trim().to_owned())
            .filter(|k| !k.is_empty());
        if let Some(key) = &api_key {
            ensure!(
                key.len() >= 4 && key.len() <= 4096 && !key.chars().any(char::is_control),
                "AI assistant API key is invalid"
            );
        }
        let timeout = Duration::from_secs(config.timeout_seconds);
        let client = config
            .trust
            .apply_to_client(
                reqwest::Client::builder()
                    .timeout(timeout)
                    .connect_timeout(Duration::from_secs(2))
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .no_proxy(),
            )
            .map_err(|_| anyhow::anyhow!("failed to configure AI assistant TLS trust"))?
            .build()
            .context("failed to build AI assistant HTTP client")?;
        let provider_kind = if loopback {
            "local-openai"
        } else if config.trust.is_explicit() {
            "internal-openai"
        } else {
            "openai-compatible"
        };
        Ok(Self {
            client,
            endpoint,
            model: config.model.trim().to_owned(),
            api_key,
            provider_kind,
            timeout,
            disable_thinking: false,
        })
    }

    /// Forward `chat_template_kwargs: {"enable_thinking": false}` for
    /// thinking-enabled internal/local OpenAI-compatible runtimes (e.g. llama.cpp / Nemotron).
    pub fn with_disable_thinking(mut self, disable_thinking: bool) -> Self {
        self.disable_thinking = disable_thinking;
        self
    }

    /// Public safe provider label (never exposes endpoint URL, IP, path, or credentials).
    pub fn provider_label(&self) -> String {
        format!("{} ({})", self.provider_kind, self.model)
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn redaction_secrets(&self) -> Vec<String> {
        self.api_key.iter().cloned().collect()
    }

    /// Opt-in bounded explanation call. Context is redacted and scanned BEFORE leaving the host.
    pub async fn explain_policy(
        &self,
        context: &Value,
        redactor: &Redactor,
    ) -> std::result::Result<AiAssistantProposal, AiAssistantError> {
        let effective_redactor = redactor.union(&Redactor::new(self.redaction_secrets()));
        let sanitized_context = effective_redactor.value_unclipped(context);
        if check_document_text(&sanitized_context, &effective_redactor).is_err() {
            return Err(AiAssistantError::SecretRejected);
        }
        let user_prompt = serde_json::to_string(&sanitized_context)
            .map_err(|_| AiAssistantError::RequestTooLarge)?;
        let mut body = json!({
            "model": self.model,
            "temperature": 0,
            "max_tokens": 512,
            "stream": false,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": SYSTEM_PROMPT },
                { "role": "user", "content": user_prompt }
            ]
        });
        if self.disable_thinking
            && let Some(object) = body.as_object_mut()
        {
            object.insert(
                "chat_template_kwargs".into(),
                json!({"enable_thinking": false}),
            );
        }
        let raw_request =
            serde_json::to_vec(&body).map_err(|_| AiAssistantError::RequestTooLarge)?;
        if raw_request.len() > MAX_REQUEST_BYTES {
            return Err(AiAssistantError::RequestTooLarge);
        }
        let mut request = self
            .client
            .post(self.endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .timeout(self.timeout)
            .body(raw_request);
        if let Some(key) = &self.api_key {
            request = request.bearer_auth(key);
        }
        let exchange = async {
            let mut response = request
                .send()
                .await
                .map_err(|_| AiAssistantError::Unavailable)?;
            if !response.status().is_success() {
                return Err(AiAssistantError::Unavailable);
            }
            if response
                .content_length()
                .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
            {
                return Err(AiAssistantError::InvalidResponse);
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| AiAssistantError::Unavailable)?
            {
                if bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|total| total > MAX_RESPONSE_BYTES)
                {
                    return Err(AiAssistantError::InvalidResponse);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(bytes)
        };
        let bytes = tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| AiAssistantError::Unavailable)??;
        Self::parse_response(&bytes, &effective_redactor)
    }

    fn parse_response(
        bytes: &[u8],
        redactor: &Redactor,
    ) -> std::result::Result<AiAssistantProposal, AiAssistantError> {
        let envelope: ChatEnvelope =
            serde_json::from_slice(bytes).map_err(|_| AiAssistantError::InvalidResponse)?;
        let Some(choice) = envelope.choices.first() else {
            return Err(AiAssistantError::InvalidResponse);
        };
        if choice.message.role != "assistant"
            || choice.message.tool_calls.is_some()
            || choice.message.function_call.is_some()
            || choice.message.refusal.is_some()
        {
            return Err(AiAssistantError::InvalidResponse);
        }
        let Some(content) = choice.message.content.as_deref() else {
            return Err(AiAssistantError::InvalidResponse);
        };
        let unique = crate::json::decode_unique(content.as_bytes(), 12)
            .map_err(|_| AiAssistantError::InvalidResponse)?;
        let parsed: RawAiProposal =
            serde_json::from_value(unique).map_err(|_| AiAssistantError::InvalidResponse)?;
        let exp_fr = parsed.explanation_fr.trim().to_owned();
        let exp_en = parsed.explanation_en.trim().to_owned();
        if exp_fr.is_empty()
            || exp_en.is_empty()
            || exp_fr.len() > 2_048
            || exp_en.len() > 2_048
            || parsed.proposed_destinations.len() > MAX_PROPOSED_DESTINATIONS
        {
            return Err(AiAssistantError::InvalidResponse);
        }
        check_no_sensitive_text(&exp_fr, redactor)
            .map_err(|_| AiAssistantError::InvalidResponse)?;
        check_no_sensitive_text(&exp_en, redactor)
            .map_err(|_| AiAssistantError::InvalidResponse)?;
        for dest in &parsed.proposed_destinations {
            if dest.host.len() > 253 || dest.protocol.len() > 32 {
                return Err(AiAssistantError::InvalidResponse);
            }
            check_no_sensitive_text(&dest.host, redactor)
                .map_err(|_| AiAssistantError::InvalidResponse)?;
            check_no_sensitive_text(&dest.protocol, redactor)
                .map_err(|_| AiAssistantError::InvalidResponse)?;
        }
        Ok(AiAssistantProposal {
            explanation_fr: exp_fr,
            explanation_en: exp_en,
            proposed_destinations: parsed.proposed_destinations,
            recommended_ttl_hours: parsed.recommended_ttl_hours,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assistant_url_validation_blocks_ssrf_metadata_and_plain_remote_http() {
        for bad_url in [
            "http://example.com/v1/chat/completions",
            "http://127.0.0.1:11434/v1/chat/completions", // allow_local_http=false
            "https://169.254.169.254/latest/meta-data",
            "https://metadata.google.internal/computeMetadata/v1",
            "https://10.0.0.5/v1/chat/completions",
            "https://user:pass@api.example.com/v1/chat/completions",
            "https://api.example.com/v1/chat/completions?token=secret",
        ] {
            let res = AiAssistantClient::new(AiAssistantConfig {
                endpoint: bad_url.into(),
                model: "qwen2.5-3b".into(),
                api_key: None,
                allow_local_http: false,
                trust: JevTrust::default(),
                timeout_seconds: 5,
            });
            assert!(res.is_err(), "expected refusal for {bad_url}");
        }
        // Explicit loopback HTTP allowed ONLY with allow_local_http=true
        let ok_local = AiAssistantClient::new(AiAssistantConfig {
            endpoint: "http://127.0.0.1:11434/v1/chat/completions".into(),
            model: "qwen2.5-3b".into(),
            api_key: None,
            allow_local_http: true,
            trust: JevTrust::default(),
            timeout_seconds: 5,
        });
        assert!(ok_local.is_ok());
        assert_eq!(
            ok_local.unwrap().provider_label(),
            "local-openai (qwen2.5-3b)"
        );
    }
}
