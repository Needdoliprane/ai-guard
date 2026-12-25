use super::{
    BackendFailure, DEFAULT_JEV_TIMEOUT_SECONDS, JevClient, JevError, JevTrust, RuleCatalog,
    local::LocalClient, transport::bounded_json,
};
use crate::{
    model::{DecisionRequest, Outcome},
    redaction::Redactor,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionSource {
    Cli,
    Environment,
    Programmatic,
}
#[derive(Clone)]
enum Engine {
    TypeSafe(JevClient),
    RustRules(RuleCatalog),
    LocalOpenAI(LocalClient),
}
/// An additional veto after the mandatory Rust policy; never an execution permission.
#[derive(Clone)]
pub struct JevBackend {
    engine: Engine,
    source: SelectionSource,
}
pub(crate) struct BackendEvaluation {
    pub outcome: Outcome,
    pub metadata: Value,
}
impl JevBackend {
    /// Closed kind and selection provenance words, for the administration
    /// configuration read. Never an endpoint, model path or key.
    pub(crate) fn describe(&self) -> (&'static str, &'static str) {
        let engine = match &self.engine {
            Engine::TypeSafe(_) => "jev_typesafe",
            Engine::RustRules(_) => "rust_rules",
            Engine::LocalOpenAI(_) => "local_model",
        };
        let source = match self.source {
            SelectionSource::Cli => "cli",
            SelectionSource::Environment => "environment",
            SelectionSource::Programmatic => "programmatic",
        };
        (engine, source)
    }

    /// Configured local model identifier when `local-openai` is selected (never URL or secret).
    pub(crate) fn local_model_name(&self) -> Option<&str> {
        match &self.engine {
            Engine::LocalOpenAI(client) => Some(client.model.as_str()),
            Engine::TypeSafe(_) | Engine::RustRules(_) => None,
        }
    }

    /// Pure synchronous dry-run check against the built-in/private exact argv catalogue
    /// when `rust-rules` is configured. Returns `None` for remote/model engines (never
    /// performs outbound network I/O during dry-run policy simulation).
    pub(crate) fn evaluate_rust_rules_dry_run(
        &self,
        argv: &[String],
    ) -> Option<Result<(Outcome, &'static str), JevError>> {
        let Engine::RustRules(catalogue) = &self.engine else {
            return None;
        };
        if argv.is_empty() {
            return Some(Ok((Outcome::Review, "outside_incomplete_exact_catalogue")));
        }
        let req = DecisionRequest {
            request_id: uuid::Uuid::nil().to_string(),
            profile: "dry_run".into(),
            command: crate::model::CommandSpec {
                argv: argv.to_vec(),
                cwd: "/workspace".into(),
            },
            project_id: None,
            sandbox_id: None,
            agent_id: None,
            session_id: None,
            correlation_id: None,
            trace_id: None,
            human_approved: false,
            approval_hash: None,
            execution_mode: None,
            provider_resolution: None,
        };
        Some(catalogue.evaluate(&req))
    }
    pub fn typesafe(client: JevClient, source: SelectionSource) -> Self {
        Self {
            engine: Engine::TypeSafe(client),
            source,
        }
    }
    pub fn rust_rules(catalogue: RuleCatalog, source: SelectionSource) -> Self {
        Self {
            engine: Engine::RustRules(catalogue),
            source,
        }
    }
    pub fn local_openai(
        endpoint: &str,
        key: Option<String>,
        model: String,
        allow_local_http: bool,
        source: SelectionSource,
    ) -> Result<Self, JevError> {
        Self::local_openai_with_trust(
            endpoint,
            key,
            model,
            allow_local_http,
            source,
            JevTrust::default(),
        )
    }
    pub fn local_openai_with_trust(
        endpoint: &str,
        key: Option<String>,
        model: String,
        allow_local_http: bool,
        source: SelectionSource,
        trust: JevTrust,
    ) -> Result<Self, JevError> {
        Self::local_openai_with_trust_and_timeout(
            endpoint,
            key,
            model,
            allow_local_http,
            source,
            trust,
            DEFAULT_JEV_TIMEOUT_SECONDS,
        )
    }

    pub fn local_openai_with_trust_and_timeout(
        endpoint: &str,
        key: Option<String>,
        model: String,
        allow_local_http: bool,
        source: SelectionSource,
        trust: JevTrust,
        timeout_seconds: u64,
    ) -> Result<Self, JevError> {
        Ok(Self {
            engine: Engine::LocalOpenAI(LocalClient::new(
                endpoint,
                key,
                model,
                allow_local_http,
                trust,
                timeout_seconds,
            )?),
            source,
        })
    }
    /// Forward `chat_template_kwargs: {"enable_thinking": false}` for
    /// thinking-enabled local OpenAI-compatible runtimes (e.g. llama.cpp / Nemotron).
    pub fn with_local_disable_thinking(mut self, disable_thinking: bool) -> Self {
        if let Engine::LocalOpenAI(client) = self.engine {
            self.engine = Engine::LocalOpenAI(client.with_disable_thinking(disable_thinking));
        }
        self
    }

    pub fn id(&self) -> &'static str {
        match self.engine {
            Engine::TypeSafe(_) => "typesafe",
            Engine::RustRules(_) => "rust_rules",
            Engine::LocalOpenAI(_) => "local_openai",
        }
    }
    pub fn validate_control_credentials<'a>(
        &self,
        credentials: impl IntoIterator<Item = &'a str>,
    ) -> anyhow::Result<()> {
        let key = match &self.engine {
            Engine::TypeSafe(client) => client.transport.key(),
            Engine::LocalOpenAI(client) => client.transport.key(),
            Engine::RustRules(_) => None,
        };
        if let Some(key) = key {
            super::validate_credential_separation(key.as_str(), credentials)?;
        }
        Ok(())
    }
    pub(crate) fn redactor(&self, base: &Redactor) -> Redactor {
        let key = match &self.engine {
            Engine::TypeSafe(client) => client.transport.key(),
            Engine::LocalOpenAI(client) => client.transport.key(),
            Engine::RustRules(_) => None,
        };
        base.union(&Redactor::new(
            key.map(|k| k.as_str().to_owned()).into_iter().collect(),
        ))
    }
    fn configuration(&self) -> Value {
        match &self.engine {
            Engine::TypeSafe(client) => {
                json!({"transport":client.transport.configuration(),"requested_model":client.model,"min_confidence":client.min_confidence})
            }
            Engine::RustRules(catalogue) => catalogue.configuration(),
            Engine::LocalOpenAI(client) => client.configuration(),
        }
    }
    pub fn validate_redaction(&self, redactor: &Redactor) -> Result<(), JevError> {
        let configuration = self.configuration();
        if redactor.value_unclipped(&configuration) != configuration {
            return Err(JevError::InvalidConfiguration);
        }
        if let Engine::RustRules(catalogue) = &self.engine {
            catalogue.validate_redaction(redactor)?;
        }
        Ok(())
    }
    pub(crate) fn metadata(&self, status: &str) -> Value {
        let configuration = self.configuration();
        let mut digest = Sha256::new();
        digest.update(b"ai-guard:decision-backend-config:v1\0");
        // Fixed, validated configuration is far below the transport budget.
        digest.update(configuration.to_string().as_bytes());
        let requested_model = configuration
            .get("requested_model")
            .cloned()
            .unwrap_or(Value::Null);
        json!({"backend":self.id(),"selection_source":self.source,"status":status,"config_sha256":hex::encode(digest.finalize()),"configuration":configuration,"requested_model":requested_model,"model":null,"confidence":null,"usage":null})
    }
    pub(crate) async fn evaluate(
        &self,
        request: &DecisionRequest,
        redactor: &Redactor,
    ) -> Result<BackendEvaluation, BackendFailure> {
        let redactor = self.redactor(redactor);
        self.validate_redaction(&redactor)?;
        let (outcome, details) = match &self.engine {
            Engine::TypeSafe(client) => {
                let answer = client.decide_with_diagnostic(request, &redactor).await?;
                let outcome = answer.outcome.clone();
                let mut details = redactor.value_unclipped(
                    &serde_json::to_value(answer).map_err(|_| JevError::InvalidResponse)?,
                );
                details["usage_provenance"] = if details["usage"].is_null() {
                    Value::Null
                } else {
                    json!("provider_declared")
                };
                details["confidence_provenance"] = json!("provider_declared_not_calibrated");
                // The durable store's historic redactor must not silently clip judge metadata.
                if redactor.value(&details) != details {
                    return Err(JevError::InvalidResponse.into());
                }
                (outcome, details)
            }
            Engine::RustRules(catalogue) => {
                // Even local evaluation uses the same masked serialized input budget.
                bounded_json(&super::masked_state(request, &redactor))?;
                let (outcome, reason) = catalogue.evaluate(request)?;
                (
                    outcome.clone(),
                    json!({"outcome":outcome,"reason":reason,"confidence":null,"model":null,"usage":null,"coverage":if reason == "validated_managed_bootstrap_structure_only" { "managed_bootstrap_structure_only_no_transitive_mediation" } else { "incomplete_exact_top_level_argv_only" }}),
                )
            }
            Engine::LocalOpenAI(client) => client.evaluate(request, &redactor).await?,
        };
        let mut metadata = self.metadata("evaluated");
        metadata
            .as_object_mut()
            .ok_or(JevError::InvalidResponse)?
            .extend(
                details
                    .as_object()
                    .ok_or(JevError::InvalidResponse)?
                    .clone(),
            );
        if redactor.value(&metadata) != metadata {
            return Err(JevError::InvalidResponse.into());
        }
        bounded_json(&metadata).map_err(|_| JevError::ResponseTooLarge)?;
        Ok(BackendEvaluation { outcome, metadata })
    }

    /// Evaluate a GuardPort v1 multi-effect summary bounded strictly by `timeout`.
    pub(crate) async fn evaluate_guard_with_timeout(
        &self,
        guard_state: Value,
        redactor: &Redactor,
        timeout: std::time::Duration,
    ) -> Result<BackendEvaluation, BackendFailure> {
        let redactor = self.redactor(redactor);
        self.validate_redaction(&redactor)?;
        let (outcome, details) = match &self.engine {
            Engine::TypeSafe(client) => {
                let answer = client
                    .decide_guard_with_timeout(guard_state, &redactor, timeout)
                    .await?;
                let outcome = answer.outcome.clone();
                let details = redactor.value_unclipped(
                    &serde_json::to_value(answer).map_err(|_| JevError::InvalidResponse)?,
                );
                (outcome, details)
            }
            Engine::RustRules(_) => (
                Outcome::Review,
                json!({"outcome": Outcome::Review, "reason": "rust_rules_guard_v1_requires_human_review"}),
            ),
            Engine::LocalOpenAI(_) => (
                Outcome::Review,
                json!({"outcome": Outcome::Review, "reason": "local_openai_guard_v1_requires_human_review"}),
            ),
        };
        let mut metadata = self.metadata("evaluated");
        if let (Some(dst), Some(src)) = (metadata.as_object_mut(), details.as_object()) {
            dst.extend(src.clone());
        }
        Ok(BackendEvaluation { outcome, metadata })
    }
}

#[cfg(test)]
#[test]
fn local_jev_timeout_changes_only_the_effective_deadline_and_fingerprint() {
    let endpoint = "http://127.0.0.1:18090/v1/chat/completions";
    let model = "fixture-local-model";
    let source = SelectionSource::Programmatic;
    let default = JevBackend::local_openai(endpoint, None, model.into(), true, source)
        .unwrap()
        .metadata("configured");
    assert_eq!(default["configuration"]["transport"]["timeout_seconds"], 5);
    assert_eq!(
        default["config_sha256"],
        "a933f30098865fd1c33e5c4abd0665ca6a41198f8dcb5e6f41d954ff75d2ce35"
    );

    let configured = |seconds| {
        JevBackend::local_openai_with_trust_and_timeout(
            endpoint,
            None,
            model.into(),
            true,
            source,
            JevTrust::default(),
            seconds,
        )
    };
    assert_eq!(configured(5).unwrap().metadata("configured"), default);
    let longer = configured(12).unwrap().metadata("configured");
    let mut expected = default["configuration"].clone();
    expected["transport"]["timeout_seconds"] = json!(12);
    assert_eq!(longer["configuration"], expected);
    assert_ne!(longer["config_sha256"], default["config_sha256"]);
    for invalid in [0, 13] {
        assert!(matches!(
            configured(invalid),
            Err(JevError::InvalidConfiguration)
        ));
    }
}
