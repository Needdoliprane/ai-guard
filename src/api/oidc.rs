//! Gateway-owned OIDC presentation. No cookie authenticates a business API.
use super::*;
use crate::audit::authentication::{
    AuthenticationActionV1 as Action, AuthenticationOutcomeV1 as Outcome,
    AuthenticationPhaseV1 as Phase, AuthenticationReasonV1 as Reason, AuthenticationReceiptV1,
    AuthenticationRecordV1, AuthenticationSessionBindingV1 as SessionBinding,
    AuthenticationSessionStateV1 as SessionState, AuthenticationTenantCandidatesV1,
    AuthenticationTokenFingerprintV1 as Fingerprint, OidcSessionKindV1 as SessionKind,
};
use crate::{
    audit::authentication::AuthenticationAudit,
    identity::{HumanCapabilityV1, PrincipalRefV1},
    oidc::{
        OidcConfigV1, OidcLogoutContext, OidcProvider, OidcTransportModeV1, PendingLogin,
        VerifiedAccess,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;
#[cfg(test)]
mod cookie_fixation_tests;
mod gateway;
mod registry;
use gateway::{admit, callback, logout, native_intent, refresh, rotate, start, tokens};
use registry::{
    ANONYMOUS_BUCKET_SLOTS, ANONYMOUS_BUCKET_STARTS, ANONYMOUS_NATIVE_START_SLOTS,
    ANONYMOUS_WEB_START_SLOTS, RegistryTenantKey, RegistryTenantLimits, VerifiedRegistryTenants,
};

/// Authorized business/data workspaces (`ovpt.workspaces.v1`) resolved deterministically
/// from enterprise OIDC claims (`workspace_claim_paths`, e.g. `["groups", "affectation"]`).
/// Never weakens `tenant_id` isolation (always intersected with the authenticated tenant).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedDataWorkspacesV1 {
    pub allowed_slugs: BTreeSet<String>,
    pub allowed_ids: BTreeSet<Uuid>,
    pub matched_claim_paths: Vec<String>,
}

impl AuthorizedDataWorkspacesV1 {
    /// Returns true if the caller may access a resource scoped to `(data_workspace_id, data_workspace_slug)`.
    pub fn allows(
        &self,
        data_workspace_id: Option<Uuid>,
        data_workspace_slug: Option<&str>,
    ) -> bool {
        match data_workspace_id {
            None => self.allowed_slugs.contains("public"),
            Some(id) => {
                self.allowed_ids.contains(&id)
                    || data_workspace_slug
                        .and_then(crate::aifm::normalize_data_workspace_slug)
                        .is_some_and(|slug| self.allowed_slugs.contains(&slug))
            }
        }
    }

    pub fn allows_str(
        &self,
        data_workspace_id: Option<&str>,
        data_workspace_slug: Option<&str>,
    ) -> bool {
        let parsed = data_workspace_id.and_then(|raw| Uuid::parse_str(raw).ok());
        self.allows(parsed, data_workspace_slug)
    }

    pub fn allows_workspace_id(&self, data_workspace_id: Uuid) -> bool {
        self.allowed_ids.contains(&data_workspace_id)
    }
}

#[derive(Clone)]
pub(super) struct OidcHumanProof {
    pub principal: PrincipalRefV1,
    pub authentication_id: String,
    pub generation: u32,
    pub digest: [u8; 32],
    pub expires_at: i64,
    pub deadline: Instant,
    pub ceiling: BTreeSet<HumanCapabilityV1>,
    pub mapping_revision: String,
    pub authorized_data_workspaces: Option<AuthorizedDataWorkspacesV1>,
}
struct Session {
    proof: OidcHumanProof,
    binding: SessionBinding,
    access: Arc<VerifiedAccess>,
    logout_context: Option<OidcLogoutContext>,
    created: Instant,
    used: Instant,
    rotating: bool,
    pending_refresh: Option<PendingRefresh>,
    maximum_expiry: i64,
    // Accounting snapshot from positive verified memberships at admission.
    // It never authorizes a request and is unrelated to GatewayState indices.
    registry_tenants: Option<VerifiedRegistryTenants>,
    /// Owned only: the tenant part Auth5 charged with this session, read back
    /// at admission. Its owed close is keyed by it; `None` (unattributed)
    /// holds back no tenant's admissions and is reported instead.
    capacity_tenant: Option<RegistryTenantKey>,
}
/// Identity-axis configuration keys of the owned close debt, in order: the
/// state (`none`, `owed`, `latched`), the owed count, the unattributed count,
/// the unattributed closes not retained, the oldest age in seconds, and the
/// last failure reason.
pub(super) const OWNED_CLOSE_DEBT_KEYS: [&str; 6] = [
    "oidc_close_debt",
    "oidc_close_debt_count",
    "oidc_close_debt_unattributed",
    "oidc_close_debt_unattributed_dropped",
    "oidc_close_debt_oldest_age_seconds",
    "oidc_close_debt_last_failure",
];
/// Admitted sessions one gateway process registers at once.
const REGISTRY_SESSION_CAPACITY: usize = 4096;
/// Absolute lifetime of an admitted session, whatever its token says.
const SESSION_MAX_AGE: Duration = Duration::from_secs(3600);
/// A session unused this long is no longer fresh.
const SESSION_IDLE: Duration = Duration::from_secs(900);
/// Expiry, absolute deadline, created age and idle bound of one session.
fn session_fresh(session: &Session) -> bool {
    session.proof.expires_at > chrono::Utc::now().timestamp()
        && session.proof.deadline > Instant::now()
        && session.created.elapsed() < SESSION_MAX_AGE
        && session.used.elapsed() < SESSION_IDLE
}
struct PendingRefresh {
    record: AuthenticationRecordV1,
    receipt: AuthenticationReceiptV1,
    deadline: Instant,
    native_close: Option<gateway::NativeCloseChoice>,
    native_logout: Option<gateway::NativeLogoutState>,
    registry_tenant: Option<RegistryTenantKey>,
}
// Cookie/PKCE correlation is unverified, bounded, expiring memory state. It
// must not reserve durable authentication capacity before provider proof.
struct BrowserTransaction {
    pending: Option<PendingLogin>,
    expected_state: [u8; 32],
    expected_correlation_token: [u8; 32],
    transaction_id: Uuid,
    operation_id: Uuid,
    session_id: Uuid,
    created: Instant,
    admission_order: u64,
    caller_bucket: [u8; 16],
}
struct NativeIntent {
    session_id: Uuid,
    operation_id: Uuid,
    // Initial login nonces have no durable authority. Only a refresh of an
    // already admitted session carries a durable pending-transition receipt.
    intention: Option<AuthenticationReceiptV1>,
    action: Action,
    previous: Option<SessionBinding>,
    created: Instant,
    admission_order: u64,
    caller_bucket: [u8; 16],
    native_close: Option<gateway::NativeCloseChoice>,
    // Preserve the same operation's accounting even if its Session disappears.
    registry_tenant: Option<RegistryTenantKey>,
}
#[derive(Serialize)]
struct TokenDelivery {
    version: u32,
    authentication_id: String,
    generation: u32,
    token_type: &'static str,
    access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    expires_at: String,
    expires_in_seconds: u64,
}
enum Delivery {
    Tokens(TokenDelivery),
    Error(&'static str),
}
struct PendingDelivery {
    result: Delivery,
    expected_correlation_token: [u8; 32],
    created: Instant,
}
struct ExchangeMarker {
    transaction_id: Uuid,
    // Retain this even before proof. If admission succeeds but the callback
    // disappears before delivery, reap must close that exact admitted session.
    session_id: Uuid,
    expected_correlation_token: [u8; 32],
    created: Instant,
}
#[derive(Default)]
struct Registry {
    transactions: HashMap<[u8; 32], BrowserTransaction>,
    deliveries: HashMap<[u8; 32], PendingDelivery>,
    exchanging: HashMap<[u8; 32], ExchangeMarker>,
    sessions: HashMap<String, Session>,
    native: HashMap<Uuid, NativeIntent>,
    next_anonymous_order: u64,
    rate: Option<gateway::StartWindow>,
    tenant_limits: Option<RegistryTenantLimits>,
    /// Owned closes not yet recorded in Auth5: logouts, registered when access
    /// is removed (revocation-first), expired sessions retired by the sweep,
    /// and sessions left durably Active at startup. Only the admissions whose
    /// memberships include the charged tenant wait for them.
    owned_close_debt: Vec<gateway::OwnedCloseDebt>,
    /// Charged tenants with a close beyond their share of the bound, not
    /// retained: their owned admissions stay refused for the life of this
    /// process. No other tenant is latched by them.
    owned_close_latched: Vec<registry::RegistryTenantKey>,
    /// Unattributed closes beyond their share, not retained; their sessions
    /// stay durably Active until a later startup reconciles them.
    owned_close_unattributed_dropped: u64,
    owned_close_last_failure: Option<gateway::CloseDebtReason>,
    owned_close_last_failure_by_tenant:
        HashMap<registry::RegistryTenantKey, gateway::CloseDebtReason>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcClaimRuleV1 {
    pub claim_path: Vec<String>,
    pub equals: String,
    pub capabilities: BTreeSet<HumanCapabilityV1>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcClaimsMappingV1 {
    pub revision: String,
    pub default_capabilities: BTreeSet<HumanCapabilityV1>,
    pub rules: Vec<OidcClaimRuleV1>,
    /// Optional Enterprise OIDC claim paths for `ovpt.workspaces.v1` workspace scoping
    /// (default when enabled: `["groups"]`, configurable e.g. `["groups", "affectation"]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_claim_paths: Option<Vec<String>>,
    /// Optional delimiter used when a matched workspace claim is a single delimited string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_value_delimiter: Option<String>,
    /// Optional prefix required and stripped from matched workspace claim values (e.g. `"ws-"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_prefix_filter: Option<String>,
    /// Optional wildcard/exact deny patterns excluded from resolved workspaces (e.g. `"*-admin"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_deny_patterns: Vec<String>,
    /// Optional explicit mapping from claim value or canonical slug to `data_workspace_id` UUID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workspace_bindings: BTreeMap<String, Uuid>,
    /// Whether the `"public"` baseline workspace is implicitly included when workspace scoping
    /// is enabled (default `true` per `ovpt.workspaces.v1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_include_public: Option<bool>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcGatewayConfigV1 {
    pub version: u32,
    pub provider: OidcConfigV1,
    pub provider_label: String,
    pub web_origin: String,
    pub mapping: OidcClaimsMappingV1,
}
impl OidcGatewayConfigV1 {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.version == 1
                && self.provider.limits.max_token_bytes <= 16_384
                && self.provider.limits.pkce_ttl_seconds <= 300,
            "unsupported OIDC gateway configuration or token bound"
        );
        let origin = reqwest::Url::parse(&self.web_origin)?;
        let callback = reqwest::Url::parse(&self.provider.web_redirect_uri)?;
        let demo = matches!(
            self.provider.transport,
            OidcTransportModeV1::IsolatedDemoHttp { .. }
        );
        anyhow::ensure!(
            self.web_origin == origin.origin().ascii_serialization()
                && (origin.scheme() == "https"
                    || (demo
                        && origin.scheme() == "http"
                        && origin
                            .host_str()
                            .and_then(|h| h
                                .trim_matches(['[', ']'])
                                .parse::<std::net::IpAddr>()
                                .ok())
                            .is_some_and(|ip| ip.is_loopback())))
                && callback.origin() == origin.origin()
                && callback.path() == "/auth/oidc/callback",
            "invalid OIDC web origin or callback"
        );
        anyhow::ensure!(
            safe_text(&self.provider_label, 128)
                && safe_text(&self.mapping.revision, 128)
                && self.mapping.rules.len() <= 64
                && self
                    .mapping
                    .default_capabilities
                    .iter()
                    .all(|cap| !cap.is_administration()),
            "invalid OIDC claim mapping"
        );
        let mut seen = BTreeSet::new();
        for rule in &self.mapping.rules {
            anyhow::ensure!(
                !rule.claim_path.is_empty()
                    && rule.claim_path.len() <= 16
                    && rule.claim_path.iter().all(|part| safe_text(part, 128))
                    && safe_text(&rule.equals, 256)
                    && !rule.capabilities.is_empty()
                    && seen.insert((rule.claim_path.clone(), rule.equals.clone())),
                "ambiguous OIDC claim mapping"
            );
        }
        self.mapping.validate_workspace_config()?;
        // Offline validation precedes opening or initializing the private audit.
        OidcProvider::new(self.provider.clone())?;
        Ok(())
    }
}
fn safe_text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
impl OidcClaimsMappingV1 {
    fn capabilities(&self, claims: &Value) -> anyhow::Result<BTreeSet<HumanCapabilityV1>> {
        let mut capabilities = self.default_capabilities.clone();
        for rule in &self.rules {
            let mut value = claims;
            let mut absent = false;
            for part in &rule.claim_path {
                let object = value
                    .as_object()
                    .ok_or_else(|| anyhow::anyhow!("invalid mapped OIDC claim path type"))?;
                match object.get(part) {
                    Some(next) => value = next,
                    None => {
                        absent = true;
                        break;
                    }
                }
            }
            if absent {
                continue;
            }
            let values = value
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("invalid mapped OIDC claim type"))?;
            anyhow::ensure!(
                values.len() <= 256
                    && values
                        .iter()
                        .all(|v| v.as_str().is_some_and(|s| safe_text(s, 256))),
                "invalid mapped OIDC claim values"
            );
            if values.iter().any(|v| v.as_str() == Some(&rule.equals)) {
                capabilities.extend(&rule.capabilities);
            }
        }
        Ok(capabilities)
    }

    pub fn workspace_scoping_enabled(&self) -> bool {
        self.workspace_claim_paths.is_some()
            || self.workspace_value_delimiter.is_some()
            || self.workspace_prefix_filter.is_some()
            || !self.workspace_deny_patterns.is_empty()
            || !self.workspace_bindings.is_empty()
            || self.workspace_include_public.is_some()
    }

    pub fn validate_workspace_config(&self) -> anyhow::Result<()> {
        if let Some(paths) = &self.workspace_claim_paths {
            anyhow::ensure!(
                !paths.is_empty() && paths.len() <= 16,
                "invalid workspace_claim_paths length"
            );
            for path in paths {
                anyhow::ensure!(
                    safe_text(path, 256)
                        && path
                            .split('.')
                            .all(|seg| !seg.trim().is_empty() && seg.len() <= 128),
                    "invalid workspace_claim_paths entry"
                );
            }
        }
        if let Some(delim) = &self.workspace_value_delimiter {
            anyhow::ensure!(
                !delim.is_empty() && delim.len() <= 8 && !delim.chars().any(char::is_control),
                "invalid workspace_value_delimiter"
            );
        }
        if let Some(prefix) = &self.workspace_prefix_filter {
            anyhow::ensure!(safe_text(prefix, 64), "invalid workspace_prefix_filter");
        }
        anyhow::ensure!(
            self.workspace_deny_patterns.len() <= 64
                && self
                    .workspace_deny_patterns
                    .iter()
                    .all(|pat| safe_text(pat, 128)),
            "invalid workspace_deny_patterns"
        );
        anyhow::ensure!(
            self.workspace_bindings.len() <= 512
                && self
                    .workspace_bindings
                    .iter()
                    .all(|(k, id)| safe_text(k, 128) && !id.is_nil()),
            "invalid workspace_bindings"
        );
        Ok(())
    }

    /// Resolve authorized business/data workspaces from OIDC JWT claims (`ovpt.workspaces.v1`,
    /// Option 3 Hybrid `groups` / `affectation`). Returns `Ok(None)` when enterprise workspace
    /// scoping is not enabled (zero impact on local open-source mode).
    pub fn resolve_authorized_data_workspaces(
        &self,
        claims: &Value,
    ) -> anyhow::Result<Option<AuthorizedDataWorkspacesV1>> {
        if !self.workspace_scoping_enabled() {
            return Ok(None);
        }
        let default_paths = ["groups".to_owned()];
        let paths: &[String] = self
            .workspace_claim_paths
            .as_deref()
            .unwrap_or(&default_paths);

        let mut allowed_slugs = BTreeSet::new();
        let mut allowed_ids = BTreeSet::new();
        let mut matched_claim_paths = Vec::new();

        for path in paths {
            let mut current = claims;
            let mut absent = false;
            for segment in path.split('.') {
                let Some(obj) = current.as_object() else {
                    absent = true;
                    break;
                };
                match obj.get(segment) {
                    Some(next) => current = next,
                    None => {
                        absent = true;
                        break;
                    }
                }
            }
            if absent || current.is_null() {
                continue;
            }
            let raw_values: Vec<String> = match current {
                Value::Array(arr) => {
                    anyhow::ensure!(arr.len() <= 256, "workspace claim array exceeds limit");
                    let mut out = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item.as_str().ok_or_else(|| {
                            anyhow::anyhow!("workspace claim element must be string")
                        })?;
                        anyhow::ensure!(safe_text(s, 256), "invalid workspace claim element");
                        out.push(s.to_owned());
                    }
                    out
                }
                Value::String(s) => {
                    anyhow::ensure!(
                        s.len() <= 4096 && !s.chars().any(char::is_control),
                        "invalid workspace claim string"
                    );
                    if let Some(delim) = &self.workspace_value_delimiter {
                        s.split(delim.as_str())
                            .map(str::trim)
                            .filter(|part| !part.is_empty())
                            .map(str::to_owned)
                            .collect()
                    } else if s.trim().is_empty() {
                        Vec::new()
                    } else {
                        vec![s.trim().to_owned()]
                    }
                }
                _ => anyhow::bail!("unsupported OIDC workspace claim JSON type"),
            };
            if raw_values.is_empty() {
                continue;
            }
            matched_claim_paths.push(path.clone());
            for raw in raw_values {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if self
                    .workspace_deny_patterns
                    .iter()
                    .any(|pat| wildcard_match_ci(pat, trimmed))
                {
                    continue;
                }
                let after_prefix = match &self.workspace_prefix_filter {
                    Some(prefix) => match trimmed.strip_prefix(prefix.as_str()) {
                        Some(rest) => rest.trim(),
                        None => continue,
                    },
                    None => trimmed,
                };
                if after_prefix.is_empty() {
                    continue;
                }
                // Strip optional `:<role>` suffix (e.g. `"finance:editor"` -> `"finance"`).
                let ws_token = after_prefix
                    .split_once(':')
                    .map(|(head, _)| head.trim())
                    .unwrap_or(after_prefix);
                if ws_token.is_empty() {
                    continue;
                }
                if let Some(bound_id) = self
                    .workspace_bindings
                    .get(trimmed)
                    .or_else(|| self.workspace_bindings.get(after_prefix))
                    .or_else(|| self.workspace_bindings.get(ws_token))
                {
                    allowed_ids.insert(*bound_id);
                }
                if let Ok(parsed_uuid) = Uuid::parse_str(ws_token)
                    && !parsed_uuid.is_nil()
                {
                    allowed_ids.insert(parsed_uuid);
                }
                if let Some(slug) = crate::aifm::normalize_data_workspace_slug(ws_token) {
                    if let Some(bound_id) = self.workspace_bindings.get(&slug) {
                        allowed_ids.insert(*bound_id);
                    }
                    allowed_slugs.insert(slug);
                }
            }
        }

        if self.workspace_include_public.unwrap_or(true) {
            allowed_slugs.insert("public".to_owned());
            if let Some(public_id) = self.workspace_bindings.get("public") {
                allowed_ids.insert(*public_id);
            }
        }

        Ok(Some(AuthorizedDataWorkspacesV1 {
            allowed_slugs,
            allowed_ids,
            matched_claim_paths,
        }))
    }
}

fn wildcard_match_ci(pattern: &str, candidate: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let c = candidate.to_ascii_lowercase();
    if !p.contains('*') {
        return p == c;
    }
    let parts: Vec<&str> = p.split('*').collect();
    let mut rest = c.as_str();
    let starts_with_wild = p.starts_with('*');
    let ends_with_wild = p.ends_with('*');
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 && !starts_with_wild {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx + 1 == parts.len() && !ends_with_wild {
            return rest.ends_with(part);
        } else {
            let Some(pos) = rest.find(part) else {
                return false;
            };
            rest = &rest[pos + part.len()..];
        }
    }
    true
}

/// An explicitly configured provider and separate operator-private audit.
/// Construction is offline. Status/profile never probe the identity provider.
pub struct OidcGateway {
    pub(super) config: OidcGatewayConfigV1,
    provider: Arc<OidcProvider>,
    pub(super) audit: Arc<AuthenticationAudit>,
    // Format changes are explicit offline operations. A live format change
    // still fails closed in the writer; this only avoids rereading the plan
    // before every admission to choose its accounting API.
    partitioned_capacity: bool,
    ca_bundle_pem: Option<String>,
    registry: Mutex<Registry>,
    #[cfg(test)]
    admission_test_now: Mutex<Option<Instant>>,
    /// Test-only: every read-back of an admission's charged tenant fails.
    #[cfg(test)]
    charged_tenant_read_fault: std::sync::atomic::AtomicBool,
    cleanup_slots: Arc<tokio::sync::Semaphore>,
}
impl OidcGateway {
    /// Monotonic time for the shared start window and native refresh owners.
    fn admission_now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = *self.admission_test_now.lock().unwrap() {
            return now;
        }
        Instant::now()
    }

    fn refresh_now(&self, kind: SessionKind) -> Instant {
        if kind == SessionKind::NativeCli {
            self.admission_now()
        } else {
            Instant::now()
        }
    }

    /// Closed transport word for the administration configuration read.
    pub(crate) fn transport_kind(&self) -> &'static str {
        match self.config.provider.transport {
            crate::oidc::OidcTransportModeV1::HttpsOnly => "https_only",
            crate::oidc::OidcTransportModeV1::IsolatedDemoHttp { .. } => "isolated_demo_http",
        }
    }
    pub(super) fn secure_cookie(&self) -> bool {
        secure_cookie_origin(&self.config.web_origin)
    }
    pub fn new(
        config: OidcGatewayConfigV1,
        audit: Arc<AuthenticationAudit>,
        ca_bundle_pem: Option<String>,
    ) -> anyhow::Result<Self> {
        let provider = Self::configured_provider(&config, ca_bundle_pem.as_deref())?;
        audit.verify()?;
        let plan = if audit.format_version()? == 4 {
            Some(audit.capacity_plan()?.ok_or_else(|| {
                anyhow::anyhow!("V4 authentication audit requires its durable capacity plan")
            })?)
        } else {
            None
        };
        Self::from_verified_plan(config, provider, audit, ca_bundle_pem, plan)
    }

    pub(super) fn new_owned(
        public: &crate::human_authority::ResolvedHumanOidcPublicV1,
        trust: Option<&crate::control_fs::PrivateFile>,
        audit: &Arc<AuthenticationAudit>,
        access: &crate::audit::authentication::AuthenticationSourceAccess<'_>,
    ) -> anyhow::Result<Self> {
        let plan = audit
            .capacity_plan_owned(access)?
            .filter(|plan| plan == public.capacity_plan())
            .ok_or_else(|| anyhow::anyhow!("owned OIDC authentication capacity differs"))?;
        let (config, ca) = public.gateway_with_trust(trust)?;
        let provider = Self::configured_provider(&config, ca.as_deref())?;
        let gateway = Self::from_verified_plan(config, provider, audit.clone(), ca, Some(plan))?;
        // No session of a previous process is re-admitted: each one still
        // durably Active is owed its close before its tenant admits again.
        gateway::owe_startup_closes(&gateway, audit.active_sessions_owned(access)?);
        Ok(gateway)
    }

    /// The owned close debt of this process for an authorized administrator,
    /// as decimal counts and closed words under `OWNED_CLOSE_DEBT_KEYS`;
    /// `None` when the registry cannot be read. Never a session or a person.
    #[cfg(test)]
    pub(super) fn owned_close_debt_entries(&self) -> Option<[(&'static str, String); 6]> {
        let registry = self.registry.lock().ok()?;
        let status = gateway::owned_close_debt_status(&registry);
        Some(format_close_debt_entries(status))
    }

    /// The owned close debt scoped strictly to one tenant administrator:
    /// counts, oldest age, latch and last failure reflect only closes attributed
    /// to `tenant_id`. Platform-wide unattributed counts and other tenants'
    /// debt or failures are never leaked into a tenant admin view.
    pub(super) fn owned_close_debt_entries_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Option<[(&'static str, String); 6]> {
        let registry = self.registry.lock().ok()?;
        let status = gateway::owned_close_debt_status_for_tenant(&registry, tenant_id);
        Some(format_close_debt_entries(status))
    }

    /// Record the closes owed since startup, best effort and bounded, under a
    /// non-waiting exclusive epoch; whatever remains is settled later.
    pub(super) fn settle_owned_startup(&self, owned: &human_sources::OwnedHumanGateway) {
        match owned.try_authentication_write() {
            Ok(write) => gateway::settle_owned_close_debt(
                self,
                &write,
                gateway::SettleScope::Every,
                gateway::STARTUP_SETTLE_LIMIT,
            ),
            Err(cause) => gateway::mark_owed_closes(self, cause.into()),
        }
    }

    fn configured_provider(
        config: &OidcGatewayConfigV1,
        ca_bundle_pem: Option<&str>,
    ) -> anyhow::Result<OidcProvider> {
        config.validate()?;
        Ok(match ca_bundle_pem {
            Some(pem) => {
                anyhow::ensure!(
                    !pem.is_empty()
                        && pem.len() <= 262_144
                        && pem.contains("-----BEGIN CERTIFICATE-----")
                        && !pem.contains("PRIVATE KEY"),
                    "invalid public OIDC CA bundle"
                );
                OidcProvider::new_with_ca(config.provider.clone(), pem.as_bytes())?
            }
            None => OidcProvider::new(config.provider.clone())?,
        })
    }

    fn from_verified_plan(
        config: OidcGatewayConfigV1,
        provider: OidcProvider,
        audit: Arc<AuthenticationAudit>,
        ca_bundle_pem: Option<String>,
        plan: Option<crate::audit::authentication::AuthenticationCapacityPlanV1>,
    ) -> anyhow::Result<Self> {
        let partitioned_capacity = plan.is_some();
        let tenant_limits = plan
            .map(|plan| {
                RegistryTenantLimits::new(plan.tenants.into_iter().map(|tenant| tenant.tenant_id))
            })
            .transpose()?;
        Ok(Self {
            config,
            provider: Arc::new(provider),
            audit,
            partitioned_capacity,
            ca_bundle_pem,
            registry: Mutex::new(Registry {
                tenant_limits,
                ..Registry::default()
            }),
            #[cfg(test)]
            admission_test_now: Mutex::new(None),
            #[cfg(test)]
            charged_tenant_read_fault: std::sync::atomic::AtomicBool::new(false),
            cleanup_slots: Arc::new(tokio::sync::Semaphore::new(32)),
        })
    }
    pub(super) fn has_fresh_session_digest(&self, digest: &[u8; 32]) -> ApiResult<bool> {
        Ok(self
            .registry
            .lock()
            .map_err(|_| audit_unavailable())?
            .sessions
            .values()
            .any(|session| session.proof.digest == *digest && session_fresh(session)))
    }

    pub(super) fn authenticate(&self, token: &str) -> ApiResult<OidcHumanProof> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if !self.has_fresh_session_digest(&digest)? {
            return Err(credential_invalid());
        }
        self.authenticate_digest(digest, None)
    }

    pub(super) fn authenticate_owned(
        &self,
        token: &str,
        owned: &human_sources::OwnedHumanGateway,
    ) -> ApiResult<OidcHumanProof> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        // Unknown input cannot select an Auth5 source or a tenant. Without an
        // admitted session in this process, or once it has expired, it is an
        // invalid credential, told apart from an outage, and decided before
        // any source is read. An expired owned session keeps its registry slot
        // until its logout or the expiry sweep of the next owned admission or
        // logout, which owes its close.
        if !self.has_fresh_session_digest(&digest)? {
            return Err(credential_invalid());
        }
        if owned.credential_collision(&digest) {
            return Err(credential_invalid());
        }
        owned.with_authentication_read_retryable(|source| {
            self.authenticate_digest_retryable(digest, Some(source))
        })
    }

    fn authenticate_digest(
        &self,
        digest: [u8; 32],
        source: Option<&crate::audit::authentication::AuthenticationSourceAccess<'_>>,
    ) -> ApiResult<OidcHumanProof> {
        match self.authenticate_digest_retryable(digest, source) {
            Ok(proof) => Ok(proof),
            Err(human_sources::AuthReadError::InProcessBusy) => Err(audit_unavailable()),
            Err(human_sources::AuthReadError::Api(err)) => Err(err),
        }
    }

    fn authenticate_digest_retryable(
        &self,
        digest: [u8; 32],
        source: Option<&crate::audit::authentication::AuthenticationSourceAccess<'_>>,
    ) -> Result<OidcHumanProof, human_sources::AuthReadError> {
        let (binding, proof) = {
            let registry = self
                .registry
                .lock()
                .map_err(|_| human_sources::AuthReadError::Api(audit_unavailable()))?;
            let session = registry
                .sessions
                .values()
                .find(|session| session.proof.digest == digest)
                .ok_or_else(|| human_sources::AuthReadError::Api(credential_invalid()))?;
            if !session_fresh(session)
                || session.proof.mapping_revision != self.config.mapping.revision
                || session.rotating
            {
                return Err(human_sources::AuthReadError::Api(credential_invalid()));
            }
            (session.binding.clone(), session.proof.clone())
        };
        self.active_binding_at_retryable(&binding, source)?;
        let mut registry = self
            .registry
            .lock()
            .map_err(|_| human_sources::AuthReadError::Api(audit_unavailable()))?;
        let session = registry
            .sessions
            .values_mut()
            .find(|session| session.proof.digest == digest)
            .ok_or_else(|| human_sources::AuthReadError::Api(credential_invalid()))?;
        if !session_fresh(session)
            || session.proof.mapping_revision != self.config.mapping.revision
            || session.rotating
        {
            return Err(human_sources::AuthReadError::Api(credential_invalid()));
        }
        session.used = Instant::now();
        Ok(proof)
    }
    pub(super) fn reauthenticate(&self, proof: &OidcHumanProof) -> ApiResult<()> {
        match self.reauthenticate_at(proof, None) {
            Ok(()) => Ok(()),
            Err(error) if error.0 == StatusCode::UNAUTHORIZED => {
                self.audit.verify().map_err(|_| audit_unavailable())?;
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn reauthenticate_owned(
        &self,
        proof: &OidcHumanProof,
        owned: &human_sources::OwnedHumanGateway,
    ) -> ApiResult<()> {
        // Fast fail-closed in-memory check before taking a read epoch so a
        // genuinely expired, revoked, rotated or mapping-stale OIDC session is
        // always refused with 401 even while another user holds the write gate.
        {
            let registry = self.registry.lock().map_err(|_| audit_unavailable())?;
            let Some(session) = registry.sessions.get(&proof.authentication_id) else {
                return Err(credential_invalid());
            };
            if session.proof.digest != proof.digest
                || session.proof.generation != proof.generation
                || session.proof.principal != proof.principal
                || session.proof.mapping_revision != proof.mapping_revision
                || proof.mapping_revision != self.config.mapping.revision
                || session.proof.ceiling != proof.ceiling
                || session.rotating
                || !session_fresh(session)
            {
                return Err(credential_invalid());
            }
        }
        owned.with_authentication_read_retryable(|source| {
            self.reauthenticate_at_retryable(proof, Some(source))
        })
    }

    fn reauthenticate_at(
        &self,
        proof: &OidcHumanProof,
        source: Option<&crate::audit::authentication::AuthenticationSourceAccess<'_>>,
    ) -> ApiResult<()> {
        match self.reauthenticate_at_retryable(proof, source) {
            Ok(()) => Ok(()),
            Err(human_sources::AuthReadError::InProcessBusy) => Err(audit_unavailable()),
            Err(human_sources::AuthReadError::Api(err)) => Err(err),
        }
    }

    fn reauthenticate_at_retryable(
        &self,
        proof: &OidcHumanProof,
        source: Option<&crate::audit::authentication::AuthenticationSourceAccess<'_>>,
    ) -> Result<(), human_sources::AuthReadError> {
        let binding = {
            let registry = self
                .registry
                .lock()
                .map_err(|_| human_sources::AuthReadError::Api(audit_unavailable()))?;
            let session = registry
                .sessions
                .get(&proof.authentication_id)
                .ok_or_else(|| human_sources::AuthReadError::Api(credential_invalid()))?;
            if session.proof.digest != proof.digest
                || session.proof.generation != proof.generation
                || session.proof.principal != proof.principal
                || session.proof.mapping_revision != proof.mapping_revision
                || (source.is_some() && proof.mapping_revision != self.config.mapping.revision)
                || session.proof.ceiling != proof.ceiling
                || session.rotating
                || !session_fresh(session)
            {
                return Err(human_sources::AuthReadError::Api(credential_invalid()));
            }
            session.binding.clone()
        };
        self.active_binding_at_retryable(&binding, source)?;
        Ok(())
    }
    fn active_binding(&self, binding: &SessionBinding) -> ApiResult<()> {
        match self.active_binding_at_retryable(binding, None) {
            Ok(()) => Ok(()),
            Err(human_sources::AuthReadError::InProcessBusy) => Err(audit_unavailable()),
            Err(human_sources::AuthReadError::Api(err)) => Err(err),
        }
    }

    fn active_binding_at_retryable(
        &self,
        binding: &SessionBinding,
        source: Option<&crate::audit::authentication::AuthenticationSourceAccess<'_>>,
    ) -> Result<(), human_sources::AuthReadError> {
        let current = match source {
            Some(source) => self.audit.session_current_owned(source, binding.session_id),
            None => self.audit.session_current(binding.session_id),
        }
        .map_err(|err| {
            if crate::audit::authentication::is_in_process_busy(&err) {
                human_sources::AuthReadError::InProcessBusy
            } else {
                human_sources::AuthReadError::Api(audit_failure(err))
            }
        })?
        .ok_or_else(|| human_sources::AuthReadError::Api(credential_invalid()))?;
        if current.binding != *binding || current.state != SessionState::Active {
            return Err(human_sources::AuthReadError::Api(credential_invalid()));
        }
        Ok(())
    }

    /// The exact admitted session of this proof is still registered and fresh:
    /// same digest and generation, not rotating, and within its expiry,
    /// absolute age and idle bounds. Memory only, never a source read.
    pub(super) fn owned_session_admitted(&self, proof: &OidcHumanProof) -> bool {
        self.registry.lock().is_ok_and(|registry| {
            registry
                .sessions
                .get(&proof.authentication_id)
                .is_some_and(|session| {
                    session.proof.digest == proof.digest
                        && session.proof.generation == proof.generation
                        && !session.rotating
                        && session_fresh(session)
                })
        })
    }

    /// Whether the OIDC initiator session recorded on a committed launch is
    /// still admitted in this gateway process: present in memory, matching
    /// principal, generation, current mapping revision, not rotating, fresh
    /// (unexpired, within max age and idle bounds), and carrying `required`
    /// in its mapped capability ceiling. Pure memory check — fails closed on
    /// logout, revocation, expiry, rotation or gateway restart. Zero token
    /// persistence into workers.
    pub(super) fn initiator_session_admits(
        &self,
        principal: &PrincipalRefV1,
        session: &crate::control::session_control::OidcInitiatorSessionV1,
        required: HumanCapabilityV1,
    ) -> bool {
        if session.validate().is_err() {
            return false;
        }
        self.registry.lock().is_ok_and(|registry| {
            registry
                .sessions
                .get(&session.authentication_id.to_string())
                .is_some_and(|admitted| {
                    admitted.proof.principal == *principal
                        && admitted.proof.generation == session.generation
                        && admitted.proof.mapping_revision == self.config.mapping.revision
                        && !admitted.rotating
                        && session_fresh(admitted)
                        && admitted.proof.ceiling.contains(&required)
                })
        })
    }

    /// Scope candidates only. Each tenant still supplies its current account,
    /// membership, organization, rights, resource ACL and durable read receipt.
    pub(super) fn owned_identity_candidates(
        &self,
        proof: &OidcHumanProof,
    ) -> ApiResult<BTreeSet<String>> {
        let registry = self.registry.lock().map_err(|_| audit_unavailable())?;
        let session = registry
            .sessions
            .get(&proof.authentication_id)
            .filter(|session| {
                session.proof.digest == proof.digest
                    && session.proof.generation == proof.generation
                    && !session.rotating
                    && session_fresh(session)
            })
            .ok_or_else(credential_invalid)?;
        let limits = registry
            .tenant_limits
            .as_ref()
            .ok_or_else(audit_unavailable)?;
        session
            .registry_tenants
            .as_ref()
            .ok_or_else(audit_unavailable)?
            .keys()
            .map(|key| {
                limits
                    .tenant_id(key)
                    .map(str::to_owned)
                    .ok_or_else(audit_unavailable)
            })
            .collect()
    }
}
pub(super) fn routes() -> Router<GatewayState> {
    Router::new()
        .route("/status", get(status))
        .route("/cli-profile", get(cli_profile))
        .route("/start", post(start))
        .route("/callback", get(callback))
        .route("/tokens", post(tokens))
        .route("/refresh", post(refresh))
        .route("/native-intent", post(native_intent))
        .route("/admit", post(admit))
        .route("/rotate", post(rotate))
        .route("/logout", post(logout))
        .route_layer(middleware::from_fn(reject_forbidden_oidc_headers))
}

async fn reject_forbidden_oidc_headers(request: Request, next: Next) -> Response {
    if super::has_forbidden_identity_header(request.headers()) {
        return invalid_request().into_response();
    }
    next.run(request).await
}
async fn status(State(state): State<GatewayState>, headers: HeaderMap) -> ApiResult<Response> {
    state
        .blocking_identity(move |state| status_sync(State(state), headers))
        .await
}
fn status_sync(State(state): State<GatewayState>, headers: HeaderMap) -> ApiResult<Response> {
    let body = match &state.oidc {
        Some(oidc) => {
            json!({"version":1,"enabled":true,"issuer":oidc.config.provider.issuer,"provider_label":oidc.config.provider_label})
        }
        None => json!({"version":1,"enabled":false}),
    };
    if let Some(oidc) = &state.oidc {
        if !public_status_origin(&headers, &oidc.config.web_origin) {
            return Err(origin_denied());
        }
        let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
        // Owned sessions are never reaped through the legacy ledger.
        if state.owned_human.is_none() {
            gateway::reap(oidc, &mut registry)?;
        }
        let unverified_anonymous = gateway::unverified_anonymous_count(&registry);
        if registry.transactions.len()
            + registry.deliveries.len()
            + registry.native.len()
            + registry.exchanging.len()
            >= 256
            && unverified_anonymous == 0
        {
            return Err(capacity());
        }
        drop(registry);
        correlation_cookie(&headers, oidc.secure_cookie())?;
    }
    Ok(Json(body).into_response())
}
async fn cli_profile(
    State(state): State<GatewayState>,
) -> ApiResult<Json<crate::oidc::OidcCliProfileV1>> {
    if state.owned_human.is_some() && state.oidc.is_some() {
        return state
            .blocking_identity(|state| {
                let owned = state
                    .owned_human
                    .as_ref()
                    .ok_or_else(human_sources::unavailable)?;
                owned.with_verified_authentication(|| {
                    let mut profile = cli_profile_dto(&state);
                    profile.native_admission_available = Some(true);
                    // Keep close-debt status strictly tenant-scoped on the
                    // authenticated administrator route (`GET /api/v1/human/admin/configuration`);
                    // never expose global or cross-tenant debt state anonymously.
                    Ok(Json(profile))
                })
            })
            .await;
    }
    Ok(Json(cli_profile_dto(&state)))
}

fn cli_profile_dto(state: &GatewayState) -> crate::oidc::OidcCliProfileV1 {
    let Some(oidc) = &state.oidc else {
        return crate::oidc::OidcCliProfileV1 {
            version: 1,
            enabled: false,
            native_admission_available: None,
            owned_close_debt: None,
            provider: None,
            ca_bundle_pem: None,
        };
    };
    // Allowlisted public provider DTO. Never serialize the gateway config.
    crate::oidc::OidcCliProfileV1 {
        version: 1,
        enabled: true,
        native_admission_available: None,
        owned_close_debt: None,
        provider: Some(oidc.config.provider.clone()),
        ca_bundle_pem: oidc.ca_bundle_pem.clone(),
    }
}

fn format_close_debt_entries(status: gateway::OwnedCloseDebtStatus) -> [(&'static str, String); 6] {
    let state = if status.latched {
        "latched"
    } else if status.count > 0 || status.unattributed_dropped > 0 {
        "owed"
    } else {
        "none"
    };
    [
        (OWNED_CLOSE_DEBT_KEYS[0], state.into()),
        (OWNED_CLOSE_DEBT_KEYS[1], status.count.to_string()),
        (OWNED_CLOSE_DEBT_KEYS[2], status.unattributed.to_string()),
        (
            OWNED_CLOSE_DEBT_KEYS[3],
            status.unattributed_dropped.to_string(),
        ),
        (
            OWNED_CLOSE_DEBT_KEYS[4],
            status
                .oldest_age_seconds
                .map_or_else(|| "none".into(), |age| age.to_string()),
        ),
        (
            OWNED_CLOSE_DEBT_KEYS[5],
            status.last_failure.unwrap_or("none").into(),
        ),
    ]
}
fn not_configured() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "oidc_not_configured",
        "OIDC is not configured on this gateway.",
        "contact_operator",
    )
}
pub(super) fn audit_unavailable() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "audit_unavailable",
        "Mandatory authentication audit is unavailable.",
        "contact_operator",
    )
}
pub(super) fn credential_invalid() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::UNAUTHORIZED,
        "credential_invalid",
        "The admitted OIDC session is unavailable, expired or revoked.",
        "authenticate",
    )
}
fn origin_denied() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::FORBIDDEN,
        "origin_denied",
        "The exact configured web origin is required.",
        "authenticate",
    )
}
fn capacity() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::TOO_MANY_REQUESTS,
        "capacity_exhausted",
        "Live authentication capacity is full.",
        "retry",
    )
}
fn conflict() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::CONFLICT,
        "session_conflict",
        "The authentication operation is consumed, superseded or pending.",
        "authenticate",
    )
}
fn audit_failure(error: anyhow::Error) -> (StatusCode, Json<Value>) {
    use crate::audit::authentication::AuthenticationAuditFailureV1 as Failure;
    match error.downcast_ref::<Failure>() {
        Some(Failure::Conflict | Failure::PhaseOrder) => conflict(),
        Some(Failure::Capacity) => audit_unavailable(),
        _ => audit_unavailable(),
    }
}
pub(super) fn human_bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let token = value.to_str().ok()?.strip_prefix("Bearer ")?;
    (!token.is_empty()
        && token.len() <= 16_384
        && !token
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace()))
    .then_some(token)
}
pub(super) fn browser_post(method: &axum::http::Method, path: &str) -> bool {
    method == "POST"
        && [
            "/auth/oidc/start",
            "/auth/oidc/tokens",
            "/auth/oidc/refresh",
            "/auth/oidc/logout",
        ]
        .contains(&path)
}
pub(super) fn same_origin(headers: &HeaderMap, expected: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    origins
        .next()
        .is_some_and(|origin| origin.as_bytes() == expected.as_bytes())
        && origins.next().is_none()
        && optional_header(headers, "sec-fetch-site", &["same-origin"])
        && optional_header(headers, "sec-fetch-mode", &["cors", "same-origin"])
}
fn optional_header(headers: &HeaderMap, name: &str, allowed: &[&str]) -> bool {
    let mut values = headers.get_all(name).iter();
    values
        .next()
        .is_none_or(|value| value.to_str().is_ok_and(|value| allowed.contains(&value)))
        && values.next().is_none()
}
pub(super) fn public_status_origin(headers: &HeaderMap, expected: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    origins
        .next()
        .is_none_or(|origin| origin.as_bytes() == expected.as_bytes())
        && origins.next().is_none()
        && optional_header(headers, "sec-fetch-site", &["same-origin", "none"])
}
pub(super) fn invalid_request() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "The authentication request is invalid or exceeds its bounds.",
        "authenticate",
    )
}
const LOOPBACK_HTTP_COOKIE_NAME: &str = "aiguard_oidc";
const HOST_HTTPS_COOKIE_NAME: &str = "__Host-aiguard_oidc";

/// Enforce `__Host-` + `Secure` cookies for every origin except explicit
/// loopback HTTP (dev/test isolation). Unparseable or non-loopback HTTP origins
/// fail closed to secure `__Host-` mode.
pub(super) fn secure_cookie_origin(web_origin: &str) -> bool {
    let Ok(origin) = reqwest::Url::parse(web_origin) else {
        return true;
    };
    let loopback_http = origin.scheme() == "http"
        && origin
            .host_str()
            .and_then(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .ok()
            })
            .is_some_and(|ip| ip.is_loopback());
    !loopback_http
}

pub(super) fn cookie_name(secure: bool) -> &'static str {
    if secure {
        HOST_HTTPS_COOKIE_NAME
    } else {
        LOOPBACK_HTTP_COOKIE_NAME
    }
}

pub(super) fn correlation_cookie(headers: &HeaderMap, secure: bool) -> ApiResult<Option<String>> {
    let expected_name = cookie_name(secure);
    let mut found = None;
    for value in headers.get_all(header::COOKIE).iter() {
        if value.as_bytes().len() > 4096 {
            return Err(invalid_request());
        }
        let value = value.to_str().map_err(|_| invalid_request())?;
        for pair in value.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            // Match ONLY the exact cookie name for the transport mode: on HTTPS
            // an unprefixed `aiguard_oidc` shadow cookie is never accepted.
            if name != expected_name {
                continue;
            }
            if found.is_some() || !hex_digest(value) {
                return Err(invalid_request());
            }
            found = Some(value.to_owned());
        }
    }
    Ok(found)
}
fn hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn cookie(value: &str, secure: bool, clear: bool) -> String {
    let max_age = if clear { 0 } else { 300 };
    if secure {
        // RFC 6265bis `__Host-` prefix requires `Secure`, `Path=/`, and NO `Domain`.
        format!(
            "{HOST_HTTPS_COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}; Secure"
        )
    } else {
        format!(
            "{LOOPBACK_HTTP_COOKIE_NAME}={value}; Path=/auth/oidc; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        )
    }
}
pub(super) fn valid_response_cookie(value: &HeaderValue, secure: bool) -> bool {
    let expected_name = cookie_name(secure);
    value.to_str().is_ok_and(|value| {
        let Some(raw) = value
            .strip_prefix(expected_name)
            .and_then(|v| v.strip_prefix('='))
            .and_then(|v| v.split(';').next())
        else {
            return false;
        };
        (raw.is_empty() || hex_digest(raw)) && value == cookie(raw, secure, raw.is_empty())
    })
}

#[cfg(test)]
pub(in crate::api) struct ControlledOidcIssuer(
    gateway::admission_tests::controlled::ControlledIssuer,
);

#[cfg(test)]
impl ControlledOidcIssuer {
    pub(in crate::api) async fn new() -> Self {
        Self(gateway::admission_tests::controlled::ControlledIssuer::new().await)
    }

    pub(in crate::api) fn issuer(&self) -> &str {
        &self.0.issuer
    }

    pub(in crate::api) fn config(&self) -> OidcConfigV1 {
        self.0.config()
    }

    pub(in crate::api) fn token(
        &self,
        client_id: &str,
        subject: &str,
        nonce: Option<&str>,
        roles: &[&str],
        jti: &str,
    ) -> String {
        self.0.token(client_id, subject, nonce, roles, jti)
    }
}
