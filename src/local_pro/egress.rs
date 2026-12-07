//! Strict two-channel outbound egress & Worker Zero-Secret policy for `Hector Local Pro`.
//!
//! Allowed outbound channels (and ONLY these two):
//! 1. Pinned outbound mTLS channel to Hector / AIFM (`https://...`, zero inbound listening port).
//! 2. Local loopback inference runtime (`Ollama` or `llama.cpp`, strictly `127.0.0.1`, `::1`, or `localhost` on explicit port).
//!
//! External LLM APIs (OpenAI, Anthropic, OpenRouter, Gemini, Mistral, Cohere, Groq, Together, DeepSeek, xAI, Azure OpenAI, Bedrock, etc.)
//! are unconditionally refused with ZERO Cloud fallback.
//!
//! Worker Zero-Secret:
//! - Child processes start from an empty environment (`env_clear()`), receiving ONLY safe explicit variables.
//! - Any ambient or configured LLM API key, OAuth token, cloud credential, or control token is scrubbed/refused.

use crate::local_pro::config::ValidatedLocalProConfig;
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

/// Explicit external LLM API provider domains that are ALWAYS refused in `Hector Local Pro`.
pub const FORBIDDEN_EXTERNAL_LLM_HOSTS: &[&str] = &[
    "openai.com",
    "api.openai.com",
    "openai.azure.com",
    "anthropic.com",
    "api.anthropic.com",
    "openrouter.ai",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "googleapis.com",
    "mistral.ai",
    "api.mistral.ai",
    "cohere.ai",
    "cohere.com",
    "api.cohere.ai",
    "api.cohere.com",
    "groq.com",
    "api.groq.com",
    "together.xyz",
    "api.together.xyz",
    "deepseek.com",
    "api.deepseek.com",
    "x.ai",
    "api.x.ai",
    "perplexity.ai",
    "api.perplexity.ai",
    "fireworks.ai",
    "api.fireworks.ai",
    "replicate.com",
    "api.replicate.com",
    "huggingface.co",
    "api-inference.huggingface.co",
    "amazonaws.com",
];

/// Exact environment variable names always forbidden in a `Hector Local Pro` child worker.
pub const FORBIDDEN_SECRET_ENV_KEYS: &[&str] = &[
    "OPENAI_API_KEY",
    "OPENAI_ORG_ID",
    "OPENAI_ORGANIZATION",
    "OPENAI_PROJECT",
    "OPENAI_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "OPENROUTER_API_KEY",
    "OPENROUTER_BASE_URL",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "MISTRAL_API_KEY",
    "COHERE_API_KEY",
    "GROQ_API_KEY",
    "TOGETHER_API_KEY",
    "DEEPSEEK_API_KEY",
    "XAI_API_KEY",
    "PERPLEXITY_API_KEY",
    "FIREWORKS_API_KEY",
    "REPLICATE_API_TOKEN",
    "HF_TOKEN",
    "HUGGINGFACE_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "AZURE_OPENAI_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CODEX_API_KEY",
    "CODEX_OAUTH_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "SLACK_TOKEN",
    "SLACK_BOT_TOKEN",
    "GOOGLE_OAUTH_TOKEN",
    "OAUTH_TOKEN",
    "ACCESS_TOKEN",
    "REFRESH_TOKEN",
    "BEARER_TOKEN",
    "HECTOR_OAUTH_TOKEN",
    "AIFM_CONTROL_TOKEN",
    "JEV_API_KEY",
    "JEV_API_KEY_FILE",
    "DATABASE_URL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    // TLS verification disable & CA injection vectors (never weaken TLS!)
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "GIT_SSL_NO_VERIFY",
    "PYTHONHTTPSVERIFY",
    "CURL_INSECURE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    // Dynamic linker, shell startup, and runtime code-injection hooks
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "JAVA_TOOL_OPTIONS",
    "PERL5OPT",
    "RUBYOPT",
    // Host socket / daemon / inference-redirect vectors
    "OLLAMA_HOST",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "KUBECONFIG",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "CONTAINER_HOST",
];

/// Suffixes/substrings that mark an environment variable as carrying a credential or secret.
const FORBIDDEN_SECRET_SUBSTRINGS: &[&str] = &[
    "API_KEY",
    "APIKEY",
    "SECRET",
    "OAUTH",
    "ACCESS_TOKEN",
    "REFRESH_TOKEN",
    "BEARER_TOKEN",
    "AUTH_TOKEN",
    "PRIVATE_KEY",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "SESSION_TOKEN",
    "COOKIE",
    "_TOKEN",
    "_PROXY",
];

/// Parsed and validated outbound HTTPS Hector / AIFM pull endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedHectorEndpoint {
    pub raw: String,
    pub host: String,
    pub port: u16,
    pub is_loopback: bool,
}

/// Parsed and validated local loopback inference endpoint (`Ollama` or `llama.cpp`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedLocalInferenceEndpoint {
    pub raw: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

/// Structured refusal reasons for local inference endpoint validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExternalLlmBlockReason {
    ForbiddenExternalProvider(String),
    NonLoopbackHost(String),
    InvalidEndpoint(String),
}

/// Verdict returned when checking an outbound target against the two-channel Local Pro policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum EgressVerdictV1 {
    AllowHectorMtls { host: String, port: u16 },
    AllowLocalLoopbackInference { host: String, port: u16 },
    Deny { reason: String },
}

/// Public, secret-free summary of the two permitted outbound channels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoChannelEgressSummaryV1 {
    pub allow_external: bool,
    pub inbound_listening_ports: u16,
    pub hector_mtls_host: String,
    pub hector_mtls_port: u16,
    pub hector_transport: String,
    pub local_inference_runtime: String,
    pub local_inference_host: String,
    pub local_inference_port: u16,
    pub local_inference_model: String,
    pub external_llm_cloud_fallback: bool,
}

/// Check if a host string refers to a known external LLM API provider.
pub fn is_forbidden_external_llm_host(host: &str) -> bool {
    let lower = host
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    FORBIDDEN_EXTERNAL_LLM_HOSTS
        .iter()
        .any(|blocked| lower == *blocked || lower.ends_with(&format!(".{blocked}")))
        || lower.starts_with("bedrock-runtime.")
}

/// Return true ONLY for strict loopback hosts (`127.0.0.1`, `::1`, `localhost`).
pub fn is_strict_loopback_host(host: &str) -> bool {
    let trimmed = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if trimmed == "localhost" {
        return true;
    }
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4 == std::net::Ipv4Addr::LOCALHOST,
        Ok(IpAddr::V6(v6)) => v6 == std::net::Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

/// Validate the pinned outbound mTLS Hector / AIFM endpoint.
/// Must be `https://`, explicit host, no embedded credentials, no query/fragment, never an external LLM API.
pub fn validate_hector_https_endpoint(raw: &str) -> Result<ParsedHectorEndpoint> {
    ensure!(
        !raw.trim().is_empty() && !raw.chars().any(char::is_control),
        "hector_channel.endpoint must be a non-empty HTTPS URL"
    );
    let url = reqwest::Url::parse(raw)
        .map_err(|e| anyhow::anyhow!("invalid hector_channel.endpoint URL: {e}"))?;
    ensure!(
        url.scheme() == "https",
        "refused fail-closed: hector_channel.endpoint must use https:// (plaintext http:// is forbidden)"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "hector_channel.endpoint must not embed credentials in URL"
    );
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "hector_channel.endpoint must not contain query parameters or fragments"
    );
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("hector_channel.endpoint missing host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    ensure!(!host.is_empty(), "hector_channel.endpoint host is empty");
    ensure!(
        !is_forbidden_external_llm_host(&host),
        "refused fail-closed: hector_channel.endpoint cannot target external LLM provider '{host}'"
    );
    ensure!(
        !is_cloud_metadata_host(&host),
        "refused fail-closed: hector_channel.endpoint cannot target cloud metadata host '{host}'"
    );
    let port = url.port_or_known_default().unwrap_or(443);
    ensure!(port > 0, "hector_channel.endpoint port must be 1..=65535");
    let is_loopback = is_strict_loopback_host(&host);
    Ok(ParsedHectorEndpoint {
        raw: url.to_string(),
        host,
        port,
        is_loopback,
    })
}

/// Validate the local loopback inference runtime endpoint (`Ollama` or `llama.cpp`).
/// Accepts ONLY `127.0.0.1`, `::1`, or `localhost` with an explicit port.
pub fn validate_local_inference_endpoint(
    raw: &str,
) -> std::result::Result<ParsedLocalInferenceEndpoint, ExternalLlmBlockReason> {
    if raw.trim().is_empty() || raw.chars().any(char::is_control) {
        return Err(ExternalLlmBlockReason::InvalidEndpoint(
            "endpoint must be a non-empty URL without control characters".to_owned(),
        ));
    }
    let url = reqwest::Url::parse(raw)
        .map_err(|e| ExternalLlmBlockReason::InvalidEndpoint(format!("URL parse error: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ExternalLlmBlockReason::InvalidEndpoint(format!(
            "unsupported scheme '{}' (expected http or https loopback)",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ExternalLlmBlockReason::InvalidEndpoint(
            "embedded URL credentials are forbidden".to_owned(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ExternalLlmBlockReason::InvalidEndpoint(
            "query and fragment are forbidden on local inference endpoint".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| ExternalLlmBlockReason::InvalidEndpoint("missing host".to_owned()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if is_forbidden_external_llm_host(&host) {
        return Err(ExternalLlmBlockReason::ForbiddenExternalProvider(host));
    }
    if !is_strict_loopback_host(&host) {
        return Err(ExternalLlmBlockReason::NonLoopbackHost(host));
    }
    let port = url.port().ok_or_else(|| {
        ExternalLlmBlockReason::InvalidEndpoint(
            "local inference endpoint MUST specify an explicit port (e.g. :11434 or :8080)"
                .to_owned(),
        )
    })?;
    if port == 0 {
        return Err(ExternalLlmBlockReason::InvalidEndpoint(
            "port 0 is forbidden".to_owned(),
        ));
    }
    Ok(ParsedLocalInferenceEndpoint {
        raw: url.to_string(),
        scheme: url.scheme().to_owned(),
        host,
        port,
    })
}

fn is_cloud_metadata_host(host: &str) -> bool {
    let clean = host
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if matches!(
        clean.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || clean.ends_with(".metadata.google.internal")
        || clean.ends_with(".metadata.goog")
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_cloud_metadata_or_link_local_ip(ip);
    }
    false
}

fn is_cloud_metadata_or_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && b == 100 && c == 100 && d == 200)
                || (a == 192 && b == 0 && c == 0 && d == 192)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_cloud_metadata_or_link_local_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible `::/96` (non-loopback)
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
                let embedded = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_cloud_metadata_or_link_local_ip(IpAddr::V4(embedded));
            }
            // AWS IMDSv2 IPv6 (`fd00:ec2::254`), link-local `fe80::/10`, unspecified `::`
            v6.is_unspecified()
                || (segs[0] & 0xffc0) == 0xfe80
                || segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
        }
    }
}

/// Evaluate a proposed outbound URL against the strict two-channel Local Pro egress policy.
pub fn evaluate_outbound_target(
    validated: &ValidatedLocalProConfig,
    target_url: &str,
) -> EgressVerdictV1 {
    if target_url.chars().any(char::is_control) {
        return EgressVerdictV1::Deny {
            reason: "outbound URL contains forbidden control characters".to_owned(),
        };
    }
    let Ok(url) = reqwest::Url::parse(target_url) else {
        return EgressVerdictV1::Deny {
            reason: "malformed outbound URL".to_owned(),
        };
    };
    if !url.username().is_empty() || url.password().is_some() {
        return EgressVerdictV1::Deny {
            reason: "outbound URL must not embed credentials (userinfo)".to_owned(),
        };
    }
    let Some(raw_host) = url.host_str() else {
        return EgressVerdictV1::Deny {
            reason: "missing host in outbound URL".to_owned(),
        };
    };
    let host = raw_host
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let Some(port) = url.port_or_known_default() else {
        return EgressVerdictV1::Deny {
            reason: format!("unsupported scheme '{}' or missing port", url.scheme()),
        };
    };

    if is_forbidden_external_llm_host(&host) {
        return EgressVerdictV1::Deny {
            reason: format!(
                "external LLM API '{host}' unconditionally blocked (allow_external=false, zero cloud fallback)"
            ),
        };
    }
    if is_cloud_metadata_host(&host) {
        return EgressVerdictV1::Deny {
            reason: format!("cloud metadata target '{host}' unconditionally blocked"),
        };
    }

    // Channel (a): exact pinned Hector / AIFM mTLS HTTPS endpoint
    if url.scheme() == "https"
        && host == validated.hector_endpoint.host
        && port == validated.hector_endpoint.port
    {
        return EgressVerdictV1::AllowHectorMtls { host, port };
    }
    if host == validated.hector_endpoint.host
        && port == validated.hector_endpoint.port
        && url.scheme() != "https"
    {
        return EgressVerdictV1::Deny {
            reason: "Hector/AIFM channel requires https:// mTLS (plaintext refused)".to_owned(),
        };
    }

    // Channel (b): exact configured local loopback inference endpoint
    if is_strict_loopback_host(&host)
        && url.scheme() == validated.local_inference_endpoint.scheme
        && port == validated.local_inference_endpoint.port
    {
        return EgressVerdictV1::AllowLocalLoopbackInference { host, port };
    }

    EgressVerdictV1::Deny {
        reason: format!(
            "outbound destination '{}://{host}:{port}' is outside the two authorized Hector Local Pro channels",
            url.scheme()
        ),
    }
}

/// Build the secret-free summary of the two permitted outbound channels.
pub fn summarize_egress(validated: &ValidatedLocalProConfig) -> TwoChannelEgressSummaryV1 {
    let hector_transport = if let Some(sock) = &validated.local_relay_socket {
        format!("local_mtls_relay_unix:{}", sock.display())
    } else if let Some(port) = validated.config.hector_channel.local_relay_port {
        format!("local_mtls_relay_loopback:127.0.0.1:{port}")
    } else {
        "direct_mtls_https".to_owned()
    };
    TwoChannelEgressSummaryV1 {
        allow_external: false,
        inbound_listening_ports: 0,
        hector_mtls_host: validated.hector_endpoint.host.clone(),
        hector_mtls_port: validated.hector_endpoint.port,
        hector_transport,
        local_inference_runtime: validated.config.local_inference.runtime.as_str().to_owned(),
        local_inference_host: validated.local_inference_endpoint.host.clone(),
        local_inference_port: validated.local_inference_endpoint.port,
        local_inference_model: validated.config.local_inference.model.clone(),
        external_llm_cloud_fallback: false,
    }
}

/// Return true if an environment variable name is forbidden under Worker Zero-Secret.
pub fn is_forbidden_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if FORBIDDEN_SECRET_ENV_KEYS
        .iter()
        .any(|forbidden| forbidden.eq_ignore_ascii_case(key))
    {
        return true;
    }
    if upper.starts_with("LD_") || upper.starts_with("DYLD_") {
        return true;
    }
    if FORBIDDEN_SECRET_SUBSTRINGS
        .iter()
        .any(|needle| upper.contains(needle))
    {
        return true;
    }
    false
}

/// Validate that configured `extra_env` entries contain zero forbidden secrets or proxies.
pub fn validate_extra_env_zero_secret(extra_env: &BTreeMap<String, String>) -> Result<()> {
    ensure!(
        extra_env.len() <= 32,
        "extra_env may contain at most 32 entries"
    );
    for (key, value) in extra_env {
        ensure!(
            !key.is_empty()
                && key.len() <= 64
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !key.bytes().next().is_some_and(|b| b.is_ascii_digit()),
            "invalid extra_env key '{key}'"
        );
        if is_forbidden_secret_env_key(key) {
            bail!(
                "refused fail-closed (Worker Zero-Secret): forbidden secret/proxy environment variable '{key}' cannot be injected into worker"
            );
        }
        ensure!(
            value.len() <= 1024 && !value.chars().any(char::is_control),
            "extra_env value for '{key}' exceeds 1024 bytes or contains forbidden control characters"
        );
        // Also refuse obvious secret token prefixes in values (defense-in-depth; never echo value!)
        if looks_like_secret_value(value) {
            bail!(
                "refused fail-closed (Worker Zero-Secret): value for '{key}' matches a forbidden API key or token format"
            );
        }
    }
    Ok(())
}

fn looks_like_secret_value(value: &str) -> bool {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    trimmed.starts_with("sk-")
        || trimmed.starts_with("sk-ant-")
        || trimmed.starts_with("sk-or-")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("glpat-")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
        || trimmed.starts_with("AIza")
        || trimmed.starts_with("AKIA")
        || trimmed.starts_with("ASIA")
        || trimmed.starts_with("hf_")
        || trimmed.starts_with("gsk_")
        || trimmed.starts_with("xai-")
        || trimmed.starts_with("eyJ")
        || lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || trimmed.starts_with("-----BEGIN ")
}

/// Result of constructing the clean, zero-secret child worker environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroSecretEnvironment {
    /// Clean child environment (applied after `Command::env_clear()`).
    pub env: BTreeMap<String, String>,
    /// Names ONLY (never values!) of forbidden ambient parent env vars scrubbed from the child.
    pub scrubbed_ambient_keys: Vec<String>,
}

/// Build a strictly allowlisted, zero-secret child worker environment.
/// Ambient process secrets are never inherited and are reported by KEY NAME ONLY.
pub fn build_zero_secret_environment<I, K>(
    validated: &ValidatedLocalProConfig,
    ambient_keys: I,
    home_override: &str,
    tmp_override: &str,
) -> Result<ZeroSecretEnvironment>
where
    I: IntoIterator<Item = K>,
    K: AsRef<str>,
{
    validate_extra_env_zero_secret(&validated.config.extra_env)?;

    let mut scrubbed_ambient_keys: Vec<String> = ambient_keys
        .into_iter()
        .map(|k| k.as_ref().to_owned())
        .filter(|k| is_forbidden_secret_env_key(k))
        .collect();
    scrubbed_ambient_keys.sort();
    scrubbed_ambient_keys.dedup();

    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_owned(),
        "/usr/bin:/bin:/usr/sbin:/sbin".to_owned(),
    );
    env.insert("HOME".to_owned(), home_override.to_owned());
    env.insert("TMPDIR".to_owned(), tmp_override.to_owned());
    env.insert("LANG".to_owned(), "C.UTF-8".to_owned());
    env.insert("LC_ALL".to_owned(), "C".to_owned());
    env.insert("TERM".to_owned(), "dumb".to_owned());
    env.insert("NO_PROXY".to_owned(), "*".to_owned());
    env.insert(
        "HECTOR_LOCAL_PRO_PROFILE".to_owned(),
        "hector_local_pro_v1".to_owned(),
    );
    env.insert(
        "HECTOR_LOCAL_PRO_ALLOW_EXTERNAL".to_owned(),
        "false".to_owned(),
    );
    env.insert(
        "HECTOR_LOCAL_INFERENCE_RUNTIME".to_owned(),
        validated.config.local_inference.runtime.as_str().to_owned(),
    );
    env.insert(
        "HECTOR_LOCAL_INFERENCE_URL".to_owned(),
        validated.local_inference_endpoint.raw.clone(),
    );
    env.insert(
        "HECTOR_LOCAL_INFERENCE_MODEL".to_owned(),
        validated.config.local_inference.model.clone(),
    );
    env.insert(
        "HECTOR_LOCAL_PRO_ACCOUNT_ID".to_owned(),
        validated.config.worker_identity.account_id.clone(),
    );
    env.insert(
        "HECTOR_LOCAL_PRO_TENANT_ID".to_owned(),
        validated.config.worker_identity.tenant_id.clone(),
    );
    env.insert(
        "HECTOR_LOCAL_PRO_GENERATION".to_owned(),
        validated.config.worker_identity.generation.to_string(),
    );

    // Apply validated non-secret extra_env, never allowing overrides of security invariants.
    const PROTECTED_KEYS: &[&str] = &[
        "PATH",
        "HOME",
        "TMPDIR",
        "NO_PROXY",
        "HECTOR_LOCAL_PRO_PROFILE",
        "HECTOR_LOCAL_PRO_ALLOW_EXTERNAL",
        "HECTOR_LOCAL_INFERENCE_RUNTIME",
        "HECTOR_LOCAL_INFERENCE_URL",
        "HECTOR_LOCAL_INFERENCE_MODEL",
        "HECTOR_LOCAL_PRO_ACCOUNT_ID",
        "HECTOR_LOCAL_PRO_TENANT_ID",
        "HECTOR_LOCAL_PRO_GENERATION",
    ];
    for (k, v) in &validated.config.extra_env {
        ensure!(
            !PROTECTED_KEYS.iter().any(|p| p.eq_ignore_ascii_case(k)),
            "extra_env cannot override protected Local Pro variable '{k}'"
        );
        env.insert(k.clone(), v.clone());
    }

    Ok(ZeroSecretEnvironment {
        env,
        scrubbed_ambient_keys,
    })
}
