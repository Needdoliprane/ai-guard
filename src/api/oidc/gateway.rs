use super::registry::{
    ANONYMOUS_START_SLOTS, NATIVE_START_SLOTS, NATIVE_STARTS, RegistryTenantKey,
    VOLATILE_START_SLOTS, VerifiedRegistryTenants,
};
use super::*;
use crate::api::human_sources::OwnedAuthenticationWrite;
use crate::oidc::{OidcClientKind, OidcError, TokenBundle};

#[cfg(test)]
#[path = "admission_tests.rs"]
pub(super) mod admission_tests;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Version {
    version: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokensRequest {
    version: u32,
    correlation_token: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    version: u32,
    intent_id: Uuid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotation {
    version: u32,
    intent_id: Uuid,
    authentication_id: Uuid,
    generation: u32,
    access_token: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refresh {
    version: u32,
    authentication_id: Uuid,
    generation: u32,
    refresh_token: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Logout {
    version: u32,
    authentication_id: Uuid,
    generation: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRequest {
    version: u32,
    action: NativeAction,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum NativeAction {
    Login,
    Refresh {
        authentication_id: Uuid,
        generation: u32,
    },
    Finish {
        intent_id: Uuid,
        outcome: NativeOutcome,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NativeOutcome {
    Cancelled,
    Failed,
}

fn configured(state: &GatewayState) -> ApiResult<Arc<OidcGateway>> {
    state.oidc.clone().ok_or_else(not_configured)
}
fn web(oidc: &OidcGateway, headers: &HeaderMap) -> ApiResult<()> {
    if same_origin(headers, &oidc.config.web_origin) {
        Ok(())
    } else {
        Err(origin_denied())
    }
}
fn native(headers: &HeaderMap) -> ApiResult<()> {
    if headers.contains_key(header::ORIGIN)
        || headers
            .get("sec-fetch-site")
            .is_some_and(|site| site != "none")
    {
        Err(origin_denied())
    } else {
        Ok(())
    }
}
async fn json_body<T: serde::de::DeserializeOwned>(request: Request) -> ApiResult<T> {
    if request.uri().query().is_some() {
        return Err(invalid_request());
    }
    let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
    if !types
        .next()
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value == "application/json" || value == "application/json; charset=utf-8"
        })
        || types.next().is_some()
    {
        return Err(invalid_request());
    }
    let bytes = tokio::time::timeout(
        Duration::from_secs(5),
        axum::body::to_bytes(request.into_body(), 35_000),
    )
    .await
    .map_err(|_| invalid_request())?
    .map_err(|_| invalid_request())?;
    serde_json::from_slice(&bytes).map_err(|_| invalid_request())
}
fn record(
    oidc: &OidcGateway,
    action: Action,
    session: Uuid,
    client: &str,
    principal: Option<PrincipalRefV1>,
    transaction: Option<Uuid>,
    operation: Uuid,
) -> AuthenticationRecordV1 {
    AuthenticationRecordV1 {
        operation_id: operation,
        action,
        phase: Phase::Intention,
        issuer: oidc.config.provider.issuer.clone(),
        client_id: client.into(),
        principal,
        transaction_id: transaction,
        session_id: Some(session),
        causal: None,
    }
}
fn result(
    mut record: AuthenticationRecordV1,
    intention: AuthenticationReceiptV1,
    outcome: Outcome,
    reason: Reason,
    principal: Option<PrincipalRefV1>,
) -> AuthenticationRecordV1 {
    record.phase = Phase::Result { outcome, reason };
    record.principal = principal;
    record.causal = Some(intention);
    record
}
fn transaction_record(
    oidc: &OidcGateway,
    transaction: &BrowserTransaction,
) -> AuthenticationRecordV1 {
    record(
        oidc,
        Action::Login,
        transaction.session_id,
        &oidc.config.provider.web_client_id,
        None,
        Some(transaction.transaction_id),
        transaction.operation_id,
    )
}
fn native_record(oidc: &OidcGateway, intent: &NativeIntent) -> AuthenticationRecordV1 {
    record(
        oidc,
        intent.action,
        intent.session_id,
        &oidc.config.provider.cli_client_id,
        intent
            .previous
            .as_ref()
            .map(|binding| binding.principal.clone()),
        None,
        intent.operation_id,
    )
}
fn provider_error(error: OidcError) -> (StatusCode, Json<Value>) {
    match error {
        OidcError::Capacity => capacity(),
        OidcError::TransportUnavailable | OidcError::InvalidMetadata | OidcError::InvalidKeys => {
            human::failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "provider_unavailable",
                "The configured identity provider is unavailable.",
                "authenticate",
            )
        }
        _ => credential_invalid(),
    }
}
fn provider_result(error: OidcError) -> (Outcome, Reason) {
    match error {
        OidcError::TransportUnavailable => (Outcome::Unknown, Reason::ProviderUnavailable),
        OidcError::ProviderRejected => (Outcome::Rejected, Reason::ProviderRejected),
        OidcError::Capacity => (Outcome::Unknown, Reason::Interrupted),
        _ => (Outcome::Rejected, Reason::InvalidResponse),
    }
}
fn session_dto(binding: &SessionBinding) -> Value {
    json!({"version":1,"authentication_id":binding.session_id,"generation":binding.generation,"expires_at":expiry(binding.expires_at_unix_seconds)})
}
fn expiry(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|value| value.to_rfc3339())
        .unwrap_or_default()
}
fn raw_digest(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.as_bytes()).into()
}
fn delivery(binding: &SessionBinding, tokens: TokenBundle) -> ApiResult<TokenDelivery> {
    let remaining = binding
        .expires_at_unix_seconds
        .saturating_sub(chrono::Utc::now().timestamp());
    if remaining <= 0 {
        return Err(credential_invalid());
    }
    Ok(TokenDelivery {
        version: 1,
        authentication_id: binding.session_id.to_string(),
        generation: binding.generation,
        token_type: "Bearer",
        access_token: tokens.access_token().into(),
        refresh_token: tokens.refresh_token().map(str::to_owned),
        expires_at: expiry(binding.expires_at_unix_seconds),
        expires_in_seconds: remaining as u64,
    })
}
fn membership(
    state: &GatewayState,
    oidc: &OidcGateway,
    access: &VerifiedAccess,
) -> ApiResult<BTreeSet<HumanCapabilityV1>> {
    membership_at(state, oidc, access, None)
}

fn membership_at(
    state: &GatewayState,
    oidc: &OidcGateway,
    access: &VerifiedAccess,
    owned: Option<(&OwnedAuthenticationWrite<'_>, &[String])>,
) -> ApiResult<BTreeSet<HumanCapabilityV1>> {
    let principal = PrincipalRefV1::HumanOidc {
        issuer: access.issuer().into(),
        subject: access.subject().into(),
    };
    let ceiling = oidc
        .config
        .mapping
        .capabilities(access.claims())
        .map_err(|_| credential_invalid())?;
    let mut allowed = false;
    let mut unavailable = false;
    let mut admission_failure = None;
    for (index, tenant) in state.tenants.iter().enumerate() {
        if owned.is_some_and(|(_, candidates)| !candidates.contains(&tenant.tenant_id)) {
            continue;
        }
        let profile =
            match state
                .io_scope
                .with_tenant_store(tenant, store_io::Lane::Read, true, |store| {
                    if let Some((owned, _)) = owned {
                        owned.audited_profile_tenant(index, store, &principal, &state.redactor)
                    } else {
                        store
                            .sqlite_api()?
                            .human_profile(&principal, &state.redactor)
                            .map_err(human::store_failure)
                    }
                }) {
                Ok(profile) => profile,
                Err(error) if owned.is_some() => return Err(error),
                Err(error) => {
                    unavailable = true;
                    admission_failure = Some(error);
                    continue;
                }
            };
        let profile = match profile {
            Ok(profile) => profile,
            Err(error) if owned.is_some() => return Err(error),
            Err(_) => {
                unavailable = true;
                continue;
            }
        };
        let current = profile.account.is_some()
            && profile.memberships.iter().any(|member| {
                member.active && member.capabilities.intersection(&ceiling).next().is_some()
            });
        if owned.is_some() && !current {
            // A tenant offered for funding must still prove its own membership.
            return Err(conflict());
        }
        allowed |= current;
    }
    if !allowed {
        if let Some(error) = admission_failure {
            return Err(error);
        }
        if unavailable {
            return Err(audit_unavailable());
        }
        return Err(human::failure(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "The verified account has no approved membership and mapped capability.",
            "contact_operator",
        ));
    }
    Ok(ceiling)
}
const START_WINDOW: Duration = Duration::from_secs(1);
const STARTS_PER_WINDOW: u32 = 16;
const ANONYMOUS_STARTS: u8 = 8;
const NATIVE_PRINCIPAL_SLOTS: usize = 4;
const NATIVE_PRINCIPAL_STARTS: u8 = 2;

/// One shared monotonic window. Only successfully admitted, verified native
/// refreshes may add principal keys; at most eight keys can exist per window.
/// Unauthenticated starts are additionally partitioned per caller bucket
/// (`ANONYMOUS_BUCKET_STARTS` inside `ANONYMOUS_STARTS`).
#[derive(Clone)]
pub(super) struct StartWindow {
    started: Instant,
    anonymous: u8,
    anonymous_buckets: HashMap<[u8; 16], u8>,
    authenticated: HashMap<String, u8>,
    tenants: HashMap<RegistryTenantKey, u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnonymousChannel {
    Web,
    Native,
}

fn anonymous_caller_bucket(request: &Request) -> [u8; 16] {
    let mut hasher = Sha256::new();
    let relayed = request
        .extensions()
        .get::<crate::api::TrustedRelayClientKey>()
        .and_then(|_| crate::api::relay_client_key(request.headers()));
    if let Some(key) = relayed {
        // Behind ingress -> dashboard every browser shares the dashboard Pod
        // as TCP peer; the trusted relay names the client instead (OPUS-028).
        hasher.update(b"oidc-anon-relay-v1:");
        hasher.update(key.as_bytes());
    } else if let Some(axum::extract::ConnectInfo(addr)) =
        request
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
    {
        hasher.update(b"oidc-anon-ip-v1:");
        match addr.ip() {
            std::net::IpAddr::V4(ip) => hasher.update(ip.octets()),
            std::net::IpAddr::V6(ip) => hasher.update(ip.octets()),
        }
    } else {
        // Never key anonymous fairness on attacker-rotatable headers like
        // User-Agent; when ConnectInfo is absent (in-process oneshot tests),
        // fall back strictly to Host/Origin so header rotation cannot evade
        // per-bucket rate or slot ceilings.
        hasher.update(b"oidc-anon-origin-v1:");
        for name in [header::HOST, header::ORIGIN] {
            if let Some(value) = request.headers().get(name) {
                let bytes = value.as_bytes();
                let len = bytes.len().min(256);
                hasher.update((len as u32).to_le_bytes());
                hasher.update(&bytes[..len]);
            } else {
                hasher.update(0u32.to_le_bytes());
            }
        }
    }
    let digest = hasher.finalize();
    let mut bucket = [0u8; 16];
    bucket.copy_from_slice(&digest[..16]);
    bucket
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct NativeCloseChoice {
    outcome: Outcome,
    reason: Reason,
}
// Process-local progress of the same original pending owner. No Serde, public
// constructor, task or map; at most one value per admitted native operation.
pub(super) struct NativeLogoutState {
    intention: AuthenticationRecordV1,
    begin: Option<AuthenticationReceiptV1>,
    refresh_result: Option<AuthenticationReceiptV1>,
    end: Option<AuthenticationReceiptV1>,
}
impl StartWindow {
    fn total(&self) -> u32 {
        u32::from(self.anonymous)
            + self
                .authenticated
                .values()
                .map(|count| u32::from(*count))
                .sum::<u32>()
    }
}

fn anonymous_slots(registry: &Registry) -> usize {
    registry.transactions.len()
        + registry.deliveries.len()
        + registry.exchanging.len()
        + registry
            .native
            .values()
            .filter(|intent| intent.previous.is_none())
            .count()
}

/// Pending session ownership bridges begin_refresh -> intent publication and
/// intent removal -> rotation completion. Retain unmatched intents as owners,
/// rather than interpreting a missing/different pending session as release.
struct NativeOwner<'a> {
    binding: &'a SessionBinding,
    tenant: Option<RegistryTenantKey>,
}
fn native_owners(registry: &Registry) -> impl Iterator<Item = NativeOwner<'_>> {
    registry
        .sessions
        .values()
        .filter(|session| {
            session.binding.kind == SessionKind::NativeCli
                && (session.rotating || session.pending_refresh.is_some())
        })
        .map(|session| NativeOwner {
            binding: &session.binding,
            tenant: session
                .pending_refresh
                .as_ref()
                .and_then(|pending| pending.registry_tenant),
        })
        .chain(registry.native.values().filter_map(move |intent| {
            let previous = intent.previous.as_ref()?;
            let represented = registry
                .sessions
                .get(&previous.session_id.to_string())
                .is_some_and(|session| {
                    session.binding == *previous
                        && session.pending_refresh.as_ref().is_some_and(|pending| {
                            pending.record.operation_id == intent.operation_id
                                && intent.intention.as_ref() == Some(&pending.receipt)
                                && pending.registry_tenant == intent.registry_tenant
                        })
                });
            (!represented).then_some(NativeOwner {
                binding: previous,
                tenant: intent.registry_tenant,
            })
        }))
}

// Prepare bounded metadata without consuming it. The caller holds the registry
// mutex through the durable admission and installs this value only on success.
fn next_window(
    registry: &Registry,
    principal: Option<&str>,
    tenant: Option<RegistryTenantKey>,
    now: Instant,
) -> ApiResult<StartWindow> {
    let mut window = registry
        .rate
        .as_ref()
        .filter(|rate| now.saturating_duration_since(rate.started) < START_WINDOW)
        .cloned()
        .unwrap_or_else(|| StartWindow {
            started: now,
            anonymous: 0,
            anonymous_buckets: HashMap::new(),
            authenticated: HashMap::new(),
            tenants: HashMap::new(),
        });
    if window.total() >= STARTS_PER_WINDOW {
        return Err(capacity());
    }
    if let Some(principal) = principal {
        if let Some(limits) = &registry.tenant_limits {
            let tenant = tenant
                .filter(|key| limits.contains(*key))
                .ok_or_else(audit_unavailable)?;
            if window.tenants.get(&tenant).copied().unwrap_or(0) >= limits.starts() {
                return Err(capacity());
            }
        }
        let starts: u32 = window
            .authenticated
            .values()
            .map(|count| u32::from(*count))
            .sum();
        if starts >= u32::from(NATIVE_STARTS)
            || window.authenticated.get(principal).copied().unwrap_or(0) >= NATIVE_PRINCIPAL_STARTS
            || !window.authenticated.contains_key(principal)
                && window.authenticated.len() >= usize::from(NATIVE_STARTS)
        {
            return Err(capacity());
        }
        *window
            .authenticated
            .entry(principal.to_owned())
            .or_default() += 1;
        if let Some(tenant) = tenant {
            *window.tenants.entry(tenant).or_default() += 1;
        }
    } else {
        if window.anonymous >= ANONYMOUS_STARTS {
            return Err(capacity());
        }
        window.anonymous += 1;
    }
    Ok(window)
}

fn next_anonymous_window(
    registry: &Registry,
    bucket: [u8; 16],
    now: Instant,
) -> ApiResult<StartWindow> {
    let mut window = registry
        .rate
        .as_ref()
        .filter(|rate| now.saturating_duration_since(rate.started) < START_WINDOW)
        .cloned()
        .unwrap_or_else(|| StartWindow {
            started: now,
            anonymous: 0,
            anonymous_buckets: HashMap::new(),
            authenticated: HashMap::new(),
            tenants: HashMap::new(),
        });
    if window.total() >= STARTS_PER_WINDOW || window.anonymous >= ANONYMOUS_STARTS {
        return Err(capacity());
    }
    let bucket_count = window.anonymous_buckets.get(&bucket).copied().unwrap_or(0);
    if bucket_count >= ANONYMOUS_BUCKET_STARTS
        || bucket_count == 0 && window.anonymous_buckets.len() >= usize::from(ANONYMOUS_STARTS)
    {
        return Err(capacity());
    }
    window.anonymous += 1;
    *window.anonymous_buckets.entry(bucket).or_default() += 1;
    Ok(window)
}

fn channel_slots(registry: &Registry, channel: AnonymousChannel) -> usize {
    match channel {
        AnonymousChannel::Web => {
            registry.transactions.len() + registry.deliveries.len() + registry.exchanging.len()
        }
        AnonymousChannel::Native => registry
            .native
            .values()
            .filter(|intent| intent.previous.is_none())
            .count(),
    }
}

fn channel_cap(channel: AnonymousChannel) -> usize {
    match channel {
        AnonymousChannel::Web => ANONYMOUS_WEB_START_SLOTS,
        AnonymousChannel::Native => ANONYMOUS_NATIVE_START_SLOTS,
    }
}

fn unverified_channel_count(registry: &Registry, channel: AnonymousChannel) -> usize {
    match channel {
        AnonymousChannel::Web => registry.transactions.len(),
        AnonymousChannel::Native => registry
            .native
            .values()
            .filter(|intent| intent.previous.is_none() && intent.intention.is_none())
            .count(),
    }
}

fn bucket_channel_count(registry: &Registry, channel: AnonymousChannel, bucket: [u8; 16]) -> usize {
    match channel {
        AnonymousChannel::Web => registry
            .transactions
            .values()
            .filter(|entry| entry.caller_bucket == bucket)
            .count(),
        AnonymousChannel::Native => registry
            .native
            .values()
            .filter(|intent| {
                intent.previous.is_none()
                    && intent.intention.is_none()
                    && intent.caller_bucket == bucket
            })
            .count(),
    }
}

pub(super) fn unverified_anonymous_count(registry: &Registry) -> usize {
    unverified_channel_count(registry, AnonymousChannel::Web)
        + unverified_channel_count(registry, AnonymousChannel::Native)
}

fn pending_new_sessions(registry: &Registry) -> usize {
    registry.sessions.len()
        + registry.transactions.len()
        + registry.exchanging.len()
        + registry
            .native
            .values()
            .filter(|intent| intent.previous.is_none())
            .count()
}

/// Evict one unverified anonymous pending start strictly within `channel`
/// (Web never evicts Native and Native never evicts Web). When multiple caller
/// buckets share the channel, prefer evicting the oldest entry belonging to the
/// most-occupied bucket so noisy callers cannot displace low-volume logins.
/// Authenticated refreshes, in-flight exchanges, completed deliveries and
/// admitted sessions remain strictly immune from anonymous eviction.
fn evict_unverified_in_channel(
    registry: &mut Registry,
    channel: AnonymousChannel,
    only: Option<[u8; 16]>,
) -> bool {
    let in_scope = |bucket: [u8; 16]| only.is_none_or(|only| only == bucket);
    let mut counts: HashMap<[u8; 16], usize> = HashMap::new();
    match channel {
        AnonymousChannel::Web => {
            for entry in registry.transactions.values() {
                *counts.entry(entry.caller_bucket).or_default() += 1;
            }
            let target = registry
                .transactions
                .iter()
                .filter(|(_, entry)| in_scope(entry.caller_bucket))
                .min_by_key(|(_, entry)| {
                    let occupancy = counts.get(&entry.caller_bucket).copied().unwrap_or(0);
                    (
                        std::cmp::Reverse(occupancy),
                        entry.created,
                        entry.admission_order,
                    )
                })
                .map(|(key, _)| *key);
            target.is_some_and(|key| registry.transactions.remove(&key).is_some())
        }
        AnonymousChannel::Native => {
            for entry in registry
                .native
                .values()
                .filter(|intent| intent.previous.is_none() && intent.intention.is_none())
            {
                *counts.entry(entry.caller_bucket).or_default() += 1;
            }
            let target = registry
                .native
                .iter()
                .filter(|(_, entry)| entry.previous.is_none() && entry.intention.is_none())
                .filter(|(_, entry)| in_scope(entry.caller_bucket))
                .min_by_key(|(_, entry)| {
                    let occupancy = counts.get(&entry.caller_bucket).copied().unwrap_or(0);
                    (
                        std::cmp::Reverse(occupancy),
                        entry.created,
                        entry.admission_order,
                    )
                })
                .map(|(key, _)| *key);
            target.is_some_and(|key| registry.native.remove(&key).is_some())
        }
    }
}

fn reserve_anonymous(
    oidc: &OidcGateway,
    registry: &mut Registry,
    channel: AnonymousChannel,
    bucket: [u8; 16],
) -> ApiResult<u64> {
    // A saturated caller bucket recycles its own oldest unverified start: a
    // 429 here would lock out every browser behind one relay peer for
    // pkce_ttl (OPUS-028). Other buckets are never displaced by this path.
    let recycle_own = bucket_channel_count(registry, channel, bucket) >= ANONYMOUS_BUCKET_SLOTS;
    let anonymous = anonymous_slots(registry);
    let in_channel = channel_slots(registry, channel);
    let cap = channel_cap(channel);
    let native = native_owners(registry).count();
    let unverified_channel = unverified_channel_count(registry, channel);
    let unverified_total = unverified_anonymous_count(registry);
    let new_sessions = pending_new_sessions(registry);
    let needed = (in_channel + 1)
        .saturating_sub(cap)
        .max((anonymous + 1).saturating_sub(ANONYMOUS_START_SLOTS))
        .max((anonymous + native + 1).saturating_sub(VOLATILE_START_SLOTS))
        .max((new_sessions + 1).saturating_sub(REGISTRY_SESSION_CAPACITY));
    // Fail closed when non-evictable entries (verified deliveries, in-flight
    // exchanges, authenticated refreshes or admitted sessions) or the opposite
    // channel occupy the bound.
    if needed > unverified_channel || needed > unverified_total {
        return Err(capacity());
    }
    // Enforce both the global and per-bucket anonymous rate limits BEFORE
    // evicting any pending entry, so rate-limited callers cannot churn logins.
    let rate = next_anonymous_window(registry, bucket, oidc.admission_now())?;
    let order = registry
        .next_anonymous_order
        .checked_add(1)
        .ok_or_else(audit_unavailable)?;
    if recycle_own && !evict_unverified_in_channel(registry, channel, Some(bucket)) {
        return Err(capacity());
    }
    for _ in 0..needed.saturating_sub(usize::from(recycle_own)) {
        if !evict_unverified_in_channel(registry, channel, None) {
            return Err(capacity());
        }
    }
    let remaining_channel = channel_slots(registry, channel);
    let remaining_anonymous = anonymous_slots(registry);
    let remaining_new_sessions = pending_new_sessions(registry);
    if remaining_channel >= cap
        || remaining_anonymous >= ANONYMOUS_START_SLOTS
        || remaining_anonymous + native >= VOLATILE_START_SLOTS
        || remaining_new_sessions >= REGISTRY_SESSION_CAPACITY
    {
        return Err(capacity());
    }
    registry.rate = Some(rate);
    registry.next_anonymous_order = order;
    Ok(order)
}

struct NativeStart {
    window: StartWindow,
    tenant: Option<RegistryTenantKey>,
}
fn native_start_window(
    oidc: &OidcGateway,
    registry: &Registry,
    session: &Session,
) -> ApiResult<NativeStart> {
    let owners: Vec<_> = native_owners(registry).collect();
    if owners.len() >= NATIVE_START_SLOTS
        || anonymous_slots(registry) + owners.len() >= VOLATILE_START_SLOTS
        || owners
            .iter()
            .filter(|owner| owner.binding.principal == session.binding.principal)
            .count()
            >= NATIVE_PRINCIPAL_SLOTS
    {
        return Err(capacity());
    }
    let principal = session
        .binding
        .principal
        .key()
        .map_err(|_| credential_invalid())?;
    let now = oidc.admission_now();
    if let Some(limits) = &registry.tenant_limits {
        if owners
            .iter()
            .any(|owner| owner.tenant.is_none_or(|key| !limits.contains(key)))
        {
            return Err(audit_unavailable());
        }
        let scope = session
            .registry_tenants
            .as_ref()
            .ok_or_else(audit_unavailable)?;
        for tenant in scope.keys() {
            if !limits.contains(tenant) {
                return Err(audit_unavailable());
            }
            if owners
                .iter()
                .filter(|owner| owner.tenant == Some(tenant))
                .count()
                >= limits.slots()
            {
                continue;
            }
            match next_window(registry, Some(&principal), Some(tenant), now) {
                Ok(window) => {
                    return Ok(NativeStart {
                        window,
                        tenant: Some(tenant),
                    });
                }
                Err(error) if error.0 == StatusCode::TOO_MANY_REQUESTS => continue,
                Err(error) => return Err(error),
            }
        }
        Err(capacity())
    } else {
        Ok(NativeStart {
            window: next_window(registry, Some(&principal), None, now)?,
            tenant: None,
        })
    }
}

struct MembershipCapacityObservation {
    tenant_ids: Vec<String>,
    failure: Option<(StatusCode, Json<Value>)>,
}

fn membership_capacity_candidates(
    state: &GatewayState,
    oidc: &OidcGateway,
    access: &VerifiedAccess,
    principal: &PrincipalRefV1,
    owned: Option<&OwnedAuthenticationWrite<'_>>,
) -> MembershipCapacityObservation {
    let ceiling = match oidc.config.mapping.capabilities(access.claims()) {
        Ok(ceiling) => ceiling,
        Err(_) => {
            return MembershipCapacityObservation {
                tenant_ids: Vec::new(),
                failure: Some(credential_invalid()),
            };
        }
    };
    let mut unavailable = false;
    let mut admission_failure = None;
    let mut candidates = Vec::new();
    for (index, tenant) in state.tenants.iter().enumerate() {
        // Internal authorization preflight only, with no human read payload
        // returned or persisted. The normal atomic, audited human_profile runs
        // again after the new proof is durably reserved; this is not authority.
        let eligible =
            state
                .io_scope
                .with_tenant_store(tenant, store_io::Lane::Read, true, |store| {
                    let snapshot = if let Some(owned) = owned {
                        owned.membership_snapshot_tenant(index, store, principal)?
                    } else {
                        store
                            .sqlite_api()?
                            .authentication_membership_snapshot(principal)
                            .map_err(human::store_failure)?
                    };
                    // This revision describes the observation, not an enduring
                    // permission. The normal audited profile is still required.
                    let _observed_revision = snapshot.authorization_revision;
                    let Some(_account) = snapshot.account.filter(|account| account.active) else {
                        return Ok(false);
                    };
                    ApiResult::Ok(snapshot.memberships.iter().any(|member| {
                        member.active && member.capabilities.intersection(&ceiling).next().is_some()
                    }))
                });
        match eligible {
            Ok(Ok(true)) => candidates.push(tenant.tenant_id.clone()),
            Ok(Ok(false)) => {}
            Err(error) => {
                unavailable = true;
                admission_failure = Some(error);
            }
            Ok(Err(_)) => unavailable = true,
        }
    }
    // No tenant is selected yet. A refused neighboring read cannot erase a
    // current allowed membership elsewhere; without one, retain the refusal.
    if !candidates.is_empty() {
        return MembershipCapacityObservation {
            tenant_ids: candidates,
            failure: None,
        };
    }
    MembershipCapacityObservation {
        tenant_ids: candidates,
        failure: admission_failure.or_else(|| unavailable.then(audit_unavailable)),
    }
}

fn membership_recovery_eligible(
    state: &GatewayState,
    oidc: &OidcGateway,
    access: &VerifiedAccess,
    principal: &PrincipalRefV1,
) -> ApiResult<bool> {
    let observation = membership_capacity_candidates(state, oidc, access, principal, None);
    if !observation.tenant_ids.is_empty() {
        Ok(true)
    } else if let Some(error) = observation.failure {
        Err(error)
    } else {
        Ok(false)
    }
}

fn subject_capacity() -> (StatusCode, Json<Value>) {
    human::failure(
        StatusCode::TOO_MANY_REQUESTS,
        "authentication_subject_capacity_exhausted",
        "This verified identity's durable authentication budget is exhausted.",
        "contact_operator",
    )
}
fn append_initial_result(
    oidc: &OidcGateway,
    owned: Option<&OwnedAuthenticationWrite<'_>>,
    record: AuthenticationRecordV1,
) -> anyhow::Result<AuthenticationReceiptV1> {
    match owned {
        Some(owned) => {
            let result = oidc
                .audit
                .append_typed_owned(&owned.epoch, owned.source, record);
            #[cfg(test)]
            owned.observe_for_test(|stamp| {
                stamp.refusal_receipt = Some(crate::audit::read_test_observer::outcome(&result))
            });
            result
        }
        None => oidc.audit.append_typed(record),
    }
}

fn fail_initial(
    oidc: &OidcGateway,
    owned: Option<&OwnedAuthenticationWrite<'_>>,
    record: AuthenticationRecordV1,
    receipt: AuthenticationReceiptV1,
    error: (StatusCode, Json<Value>),
    principal: Option<PrincipalRefV1>,
) -> (StatusCode, Json<Value>) {
    let (outcome, reason, verified) = if error.0 == StatusCode::FORBIDDEN {
        (Outcome::Rejected, Reason::NoMembership, principal)
    } else {
        (Outcome::Rejected, Reason::InvalidResponse, None)
    };
    match append_initial_result(
        oidc,
        owned,
        result(record, receipt, outcome, reason, verified),
    ) {
        Ok(_) => error,
        Err(error) => audit_failure(error),
    }
}

fn fail_accounting_preflight(
    oidc: &OidcGateway,
    owned: Option<&OwnedAuthenticationWrite<'_>>,
    record: AuthenticationRecordV1,
    receipt: AuthenticationReceiptV1,
    error: (StatusCode, Json<Value>),
) -> (StatusCode, Json<Value>) {
    // The initial verified evidence retains its principal. The closed terminal
    // format uses no principal for an invalid or interrupted initial admission.
    // Never leave its funded intention pending or promote a later membership
    // observation to an unscoped admission.
    let (outcome, reason) = if error.0 == StatusCode::UNAUTHORIZED {
        (Outcome::Rejected, Reason::InvalidResponse)
    } else {
        (Outcome::Unknown, Reason::Interrupted)
    };
    match append_initial_result(oidc, owned, result(record, receipt, outcome, reason, None)) {
        Ok(_) => error,
        Err(error) => audit_failure(error),
    }
}
struct NewAdmission<'a> {
    record: AuthenticationRecordV1,
    access: VerifiedAccess,
    raw: &'a str,
    refresh: Option<&'a str>,
    logout_context: Option<OidcLogoutContext>,
    kind: SessionKind,
    browser_transaction: Option<([u8; 32], Uuid)>,
}

fn validate_initial_proof(
    oidc: &OidcGateway,
    access: &VerifiedAccess,
    session_id: Uuid,
    browser_transaction: Option<([u8; 32], Uuid)>,
) -> ApiResult<()> {
    if access.expires_at() <= chrono::Utc::now().timestamp() {
        return Err(credential_invalid());
    }
    if let Some((key, transaction)) = browser_transaction {
        let registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
        if registry.exchanging.get(&key).is_none_or(|entry| {
            entry.transaction_id != transaction
                || entry.session_id != session_id
                || entry.created.elapsed() >= Duration::from_secs(35)
        }) {
            return Err(conflict());
        }
    }
    Ok(())
}

#[cfg(test)]
fn install(
    state: &GatewayState,
    oidc: &OidcGateway,
    admission: NewAdmission<'_>,
) -> ApiResult<SessionBinding> {
    install_until_with(state, oidc, admission, None, None)
}

fn install_until_with(
    state: &GatewayState,
    oidc: &OidcGateway,
    admission: NewAdmission<'_>,
    native_deadline: Option<Instant>,
    epoch: Option<crate::human_authority::HumanSourcesWriteEpoch>,
) -> ApiResult<SessionBinding> {
    let NewAdmission {
        record,
        access,
        raw,
        refresh,
        logout_context,
        kind,
        browser_transaction,
    } = admission;
    let session_id = record.session_id.ok_or_else(invalid_request)?;
    // The blocking queue cannot extend the lifetime of the provider proof or
    // its browser exchange marker. Recheck before the first durable intention;
    // the registry check below is repeated at the actual session mutation.
    validate_initial_proof(oidc, &access, session_id, browser_transaction)?;
    let owned = match &state.owned_human {
        Some(gateway)
            if ((kind == SessionKind::NativeCli
                && browser_transaction.is_none()
                && native_deadline.is_some())
                || (kind == SessionKind::WebPkce && browser_transaction.is_some()))
                && oidc.partitioned_capacity =>
        {
            Some(match epoch {
                Some(epoch) => gateway.authentication_write_with(epoch)?,
                None => gateway.authentication_write()?,
            })
        }
        Some(_) => return Err(human_sources::unavailable()),
        None => None,
    };
    let owned = owned.as_ref();
    let principal = PrincipalRefV1::HumanOidc {
        issuer: access.issuer().into(),
        subject: access.subject().into(),
    };
    let access_fingerprint = Fingerprint::access_token(raw);
    // VerifiedAccess is produced only by the configured provider's verifier.
    // Reserve durable audit capacity before audited membership reads or any
    // session mutation. V4's metadata-only preflight selects accounting from
    // verified memberships; it produces no business audit or authorization.
    // Anonymous nonce creation and rejected provider input never reach here.
    let mut preflight_failure = None;
    let mut unscoped = false;
    let mut registry_memberships = Vec::new();
    let pending = if oidc.partitioned_capacity {
        let observation = membership_capacity_candidates(state, oidc, &access, &principal, owned);
        if let Some(owned) = owned {
            // Revocation-first logout: owed closes are recorded before new
            // access opens. Expired sessions become owed first. Settlement is
            // best effort, bounded and limited to this admission's tenants;
            // the registry gate below refuses it only while one of them owes.
            let scope = SettleScope::Tenants(observation.tenant_ids.as_slice());
            sweep_expired_owned(state, oidc, &scope);
            settle_owned_close_debt(oidc, owned, scope, SETTLE_LIMIT);
            // A tenant that still owes refuses here, before this admission's
            // durable intention: the refused attempt writes nothing. The gate
            // under the registry lock below closes the race with a logout.
            let owing = {
                let registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
                let tenants = registry
                    .tenant_limits
                    .as_ref()
                    .and_then(|limits| limits.verified_memberships(&observation.tenant_ids).ok());
                tenants.is_some_and(|tenants| owes_owned_close(&registry, Some(&tenants)))
            };
            if owing {
                return Err(audit_unavailable());
            }
        }
        unscoped = observation.tenant_ids.is_empty();
        preflight_failure = observation.failure;
        registry_memberships = observation.tenant_ids.clone();
        let candidates = AuthenticationTenantCandidatesV1::from_verified_memberships(
            principal.clone(),
            observation.tenant_ids,
        )
        .map_err(audit_failure)?;
        // Metadata I/O cannot prolong the provider proof or browser exchange.
        validate_initial_proof(oidc, &access, session_id, browser_transaction)?;
        if let Some(owned) = owned {
            owned.check()?;
            if native_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(conflict());
            }
            oidc.audit.begin_verified_initial_with_candidates_owned(
                &owned.epoch,
                owned.source,
                record.clone(),
                principal.clone(),
                access_fingerprint,
                candidates,
            )
        } else {
            oidc.audit.begin_verified_initial_scoped(
                record.clone(),
                principal.clone(),
                access_fingerprint,
                candidates,
            )
        }
        .map_err(audit_failure)?
    } else {
        match oidc.audit.begin_verified_initial(
        record.clone(),
        principal.clone(),
        access_fingerprint,
    ) {
        Ok(pending) => pending,
        Err(error)
            if error
                .downcast_ref::<crate::audit::authentication::AuthenticationAuditFailureV1>()
                == Some(
                    &crate::audit::authentication::AuthenticationAuditFailureV1::SubjectCapacity,
                ) =>
        {
            if !membership_recovery_eligible(state, oidc, &access, &principal)? {
                return Err(subject_capacity());
            }
            validate_initial_proof(oidc, &access, session_id, browser_transaction)?;
            oidc.audit
                .begin_verified_initial_after_membership(
                    record.clone(),
                    principal.clone(),
                    access_fingerprint,
                )
                .map_err(audit_failure)?
        }
        Err(error) => return Err(audit_failure(error)),
        }
    };
    if !pending.inserted {
        return Err(conflict());
    }
    let receipt = pending.receipt;
    if let Some(error) = preflight_failure {
        return Err(fail_accounting_preflight(
            oidc, owned, record, receipt, error,
        ));
    }
    if state.credential_index.lookup(raw).is_some()
        || match owned {
            Some(owned) => owned.credential_collision(&raw_digest(raw)),
            None => human::reject_control_collision(state, raw, None).is_err(),
        }
    {
        return Err(fail_initial(
            oidc,
            owned,
            record,
            receipt,
            credential_invalid(),
            None,
        ));
    }
    let ceiling = match membership_at(
        state,
        oidc,
        &access,
        owned.map(|scope| (scope, registry_memberships.as_slice())),
    ) {
        Ok(value) => value,
        Err(error)
            if owned.is_some()
                && !matches!(error.0, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED) =>
        {
            return Err(fail_accounting_preflight(
                oidc, owned, record, receipt, error,
            ));
        }
        Err(error) => {
            return Err(fail_initial(
                oidc,
                owned,
                record,
                receipt,
                error,
                Some(principal),
            ));
        }
    };
    if unscoped {
        // A membership added after the preflight requires a new verified
        // admission. This exact intention cannot change accounting owner.
        return Err(fail_accounting_preflight(
            oidc,
            owned,
            record,
            receipt,
            conflict(),
        ));
    }
    let mut registry = match oidc.registry.lock() {
        Ok(registry) => registry,
        Err(_) if owned.is_some() => {
            return Err(fail_accounting_preflight(
                oidc,
                owned,
                record,
                receipt,
                audit_unavailable(),
            ));
        }
        Err(_) => return Err(audit_unavailable()),
    };
    if let Some((key, transaction)) = browser_transaction
        && registry.exchanging.get(&key).is_none_or(|entry| {
            entry.transaction_id != transaction
                || entry.session_id != session_id
                || entry.created.elapsed() >= Duration::from_secs(35)
        })
    {
        return Err(conflict());
    }
    if registry.sessions.len() >= REGISTRY_SESSION_CAPACITY
        || registry
            .sessions
            .values()
            .filter(|session| session.proof.principal == principal && session_fresh(session))
            .count()
            >= 64
    {
        return Err(fail_initial(
            oidc,
            owned,
            record,
            receipt,
            capacity(),
            Some(principal),
        ));
    }
    let registry_tenants = match registry.tenant_limits.as_ref() {
        Some(limits) => match limits.verified_memberships(&registry_memberships) {
            Ok(scope) => Some(scope),
            Err(error) => {
                return Err(fail_initial(
                    oidc,
                    owned,
                    record,
                    receipt,
                    error,
                    Some(principal),
                ));
            }
        },
        None => None,
    };
    // Under the same registry lock as the insert below: a logout registers its
    // close here before any durable attempt, so no access opens past it.
    if owned.is_some() && owes_owned_close(&registry, registry_tenants.as_ref()) {
        return Err(fail_accounting_preflight(
            oidc,
            owned,
            record,
            receipt,
            audit_unavailable(),
        ));
    }
    let now = chrono::Utc::now().timestamp();
    let authenticated_at = Instant::now();
    let maximum_expiry = now.saturating_add(SESSION_MAX_AGE.as_secs() as i64);
    let expires_at = access.expires_at().min(maximum_expiry);
    if expires_at <= now {
        return Err(fail_initial(
            oidc,
            owned,
            record,
            receipt,
            credential_invalid(),
            Some(principal),
        ));
    }
    let binding = SessionBinding {
        session_id,
        generation: 1,
        principal: principal.clone(),
        issuer: access.issuer().into(),
        client_id: access.client_id().into(),
        kind,
        access_fingerprint,
        refresh_fingerprint: refresh.map(Fingerprint::refresh_token),
        expires_at_unix_seconds: expires_at,
    };
    if let Some(owned) = owned {
        if let Err(error) = owned.check() {
            return Err(fail_accounting_preflight(
                oidc,
                Some(owned),
                record,
                receipt,
                error,
            ));
        }
        if native_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(fail_accounting_preflight(
                oidc,
                Some(owned),
                record,
                receipt,
                conflict(),
            ));
        }
    }
    let terminal = result(
        record,
        receipt,
        Outcome::Succeeded,
        Reason::Verified,
        Some(principal.clone()),
    );
    match owned {
        Some(owned) => {
            let result = oidc.audit.admit_session_owned(
                &owned.epoch,
                owned.source,
                terminal,
                binding.clone(),
            );
            #[cfg(test)]
            owned.observe_for_test(|stamp| {
                stamp.admission_receipt = Some(crate::audit::read_test_observer::outcome(&result))
            });
            result
        }
        None => oidc.audit.admit_session(terminal, binding.clone()),
    }
    .map_err(audit_failure)?;
    // Owned: the tenant part Auth5 charged; this session's owed close is
    // keyed by it.
    let capacity_tenant = owned.and_then(|owned| {
        charged_tenant(
            oidc,
            &registry,
            owned,
            session_id,
            registry_tenants.as_ref(),
        )
    });
    if let Some(owned) = owned
        && let Err(error) = owned.check()
    {
        // Durably Active, never registered: owed its close like a restart.
        let debt = OwnedCloseDebt::new(oidc, binding, CloseKind::Interrupted, capacity_tenant);
        owe_owned_close(&mut registry, debt);
        return Err(error);
    }
    let authorized_data_workspaces = oidc
        .config
        .mapping
        .resolve_authorized_data_workspaces(access.claims())
        .map_err(|_| credential_invalid())?;
    let proof = OidcHumanProof {
        principal,
        authentication_id: session_id.to_string(),
        generation: 1,
        digest: raw_digest(raw),
        expires_at,
        deadline: authenticated_at
            + Duration::from_secs(expires_at.saturating_sub(now).max(0) as u64),
        ceiling,
        mapping_revision: oidc.config.mapping.revision.clone(),
        authorized_data_workspaces,
    };
    registry.sessions.insert(
        session_id.to_string(),
        Session {
            proof,
            binding: binding.clone(),
            access: Arc::new(access),
            logout_context,
            created: Instant::now(),
            used: Instant::now(),
            rotating: false,
            pending_refresh: None,
            maximum_expiry,
            registry_tenants,
            capacity_tenant,
        },
    );
    if let Some(owned) = owned
        && let Err(error) = owned.check()
    {
        if let Some(session) = registry.sessions.remove(&session_id.to_string()) {
            let debt = OwnedCloseDebt::new(
                oidc,
                session.binding,
                CloseKind::Interrupted,
                capacity_tenant,
            );
            owe_owned_close(&mut registry, debt);
        }
        return Err(error);
    }
    Ok(binding)
}
fn close_record(
    oidc: &OidcGateway,
    session: &Session,
    action: Action,
    reason: Reason,
) -> ApiResult<()> {
    let intention = record(
        oidc,
        action,
        session.binding.session_id,
        &session.binding.client_id,
        Some(session.binding.principal.clone()),
        None,
        Uuid::new_v4(),
    );
    let receipt = oidc
        .audit
        .append_typed(intention.clone())
        .map_err(audit_failure)?;
    oidc.audit
        .close_session(
            result(
                intention,
                receipt,
                Outcome::Succeeded,
                reason,
                Some(session.binding.principal.clone()),
            ),
            session.binding.generation,
            session.binding.access_fingerprint,
        )
        .map_err(audit_failure)?;
    Ok(())
}
// Native admission ownership is released only after the exact durable close.
// An audit error keeps the same unusable pending session/intent counted. Never
// recreate a session or treat a missing/different owner as permission to close.
fn retain_native_close_choice(
    registry: &mut Registry,
    binding: &SessionBinding,
    operation: Uuid,
    receipt: &AuthenticationReceiptV1,
    outcome: Outcome,
    reason: Reason,
) -> ApiResult<(AuthenticationRecordV1, NativeCloseChoice)> {
    if binding.kind != SessionKind::NativeCli {
        return Err(conflict());
    }
    let record = if let Some(session) = registry.sessions.get(&binding.session_id.to_string()) {
        let pending = session.pending_refresh.as_ref().ok_or_else(conflict)?;
        if session.binding != *binding
            || !session.rotating
            || pending.record.operation_id != operation
            || pending.receipt != *receipt
        {
            return Err(conflict());
        }
        pending.record.clone()
    } else {
        // A missing original session cannot prove that no logout promise was
        // started. Keep an orphan intent counted, without reconstructing state.
        return Err(audit_unavailable());
    };
    let mut choice = registry
        .sessions
        .get(&binding.session_id.to_string())
        .and_then(|session| session.pending_refresh.as_ref())
        .and_then(|pending| pending.native_close);
    for intent in registry.native.values().filter(|intent| {
        intent.operation_id == operation
            && intent.previous.as_ref() == Some(binding)
            && intent.intention.as_ref() == Some(receipt)
    }) {
        if let Some(retained) = intent.native_close {
            if choice.is_some_and(|choice| choice != retained) {
                return Err(conflict());
            }
            choice = Some(retained);
        }
    }
    let choice = choice.unwrap_or(NativeCloseChoice { outcome, reason });
    if let Some(session) = registry.sessions.get_mut(&binding.session_id.to_string())
        && let Some(pending) = session.pending_refresh.as_mut()
    {
        pending.native_close = Some(choice);
    }
    for intent in registry.native.values_mut().filter(|intent| {
        intent.operation_id == operation
            && intent.previous.as_ref() == Some(binding)
            && intent.intention.as_ref() == Some(receipt)
    }) {
        intent.native_close = Some(choice);
    }
    Ok((record, choice))
}

fn retire_native_owner(
    registry: &mut Registry,
    binding: &SessionBinding,
    operation: Uuid,
    receipt: &AuthenticationReceiptV1,
) {
    registry.sessions.remove(&binding.session_id.to_string());
    registry.native.retain(|_, intent| {
        !(intent.operation_id == operation
            && intent.previous.as_ref() == Some(binding)
            && intent.intention.as_ref() == Some(receipt))
    });
}

fn close_native_operation(
    oidc: &OidcGateway,
    registry: &mut Registry,
    binding: &SessionBinding,
    operation: Uuid,
    receipt: &AuthenticationReceiptV1,
    outcome: Outcome,
    reason: Reason,
) -> ApiResult<()> {
    let (record, choice) =
        retain_native_close_choice(registry, binding, operation, receipt, outcome, reason)?;
    if registry
        .sessions
        .get(&binding.session_id.to_string())
        .and_then(|session| session.pending_refresh.as_ref())
        .is_some_and(|pending| pending.native_logout.is_some())
    {
        complete_native_logout(oidc, registry, binding, operation, receipt, record, choice)?;
    } else {
        oidc.audit
            .close_session(
                result(
                    record,
                    receipt.clone(),
                    choice.outcome,
                    choice.reason,
                    Some(binding.principal.clone()),
                ),
                binding.generation,
                binding.access_fingerprint,
            )
            .map_err(audit_failure)?;
    }
    retire_native_owner(registry, binding, operation, receipt);
    Ok(())
}

fn native_logout_state<'a>(
    registry: &'a mut Registry,
    binding: &SessionBinding,
    operation: Uuid,
    receipt: &AuthenticationReceiptV1,
) -> ApiResult<&'a mut NativeLogoutState> {
    let session = registry
        .sessions
        .get_mut(&binding.session_id.to_string())
        .ok_or_else(audit_unavailable)?;
    let pending = session
        .pending_refresh
        .as_mut()
        .ok_or_else(audit_unavailable)?;
    if session.binding != *binding
        || !session.rotating
        || pending.record.operation_id != operation
        || pending.receipt != *receipt
    {
        return Err(conflict());
    }
    pending.native_logout.as_mut().ok_or_else(audit_unavailable)
}

fn complete_native_logout(
    oidc: &OidcGateway,
    registry: &mut Registry,
    binding: &SessionBinding,
    operation: Uuid,
    receipt: &AuthenticationReceiptV1,
    refresh_record: AuthenticationRecordV1,
    choice: NativeCloseChoice,
) -> ApiResult<()> {
    // No V2/generic fallback. This is a metadata transition, not permission to
    // issue or reissue a provider request. Migration is an explicit operation.
    if !matches!(
        oidc.audit
            .format_version()
            .map_err(|_| audit_unavailable())?,
        3 | 4
    ) {
        return Err(audit_unavailable());
    }
    let (intention, begin, refresh_result, end) = {
        let state = native_logout_state(registry, binding, operation, receipt)?;
        (
            state.intention.clone(),
            state.begin.clone(),
            state.refresh_result.clone(),
            state.end.clone(),
        )
    };
    let begin = match begin {
        Some(ack) => ack,
        None => {
            let ack = oidc
                .audit
                .begin_native_logout_during_refresh(
                    intention.clone(),
                    binding.clone(),
                    operation,
                    receipt.clone(),
                )
                .map_err(|_| audit_unavailable())?;
            native_logout_state(registry, binding, operation, receipt)?.begin = Some(ack.clone());
            ack
        }
    };
    let refresh_result = match refresh_result {
        Some(ack) => ack,
        None => {
            let ack = oidc
                .audit
                .close_session(
                    result(
                        refresh_record,
                        receipt.clone(),
                        choice.outcome,
                        choice.reason,
                        Some(binding.principal.clone()),
                    ),
                    binding.generation,
                    binding.access_fingerprint,
                )
                .map_err(|_| audit_unavailable())?;
            native_logout_state(registry, binding, operation, receipt)?.refresh_result =
                Some(ack.clone());
            ack
        }
    };
    if end.is_none() {
        let ack = oidc
            .audit
            .record_native_logout_after_refresh_closed(
                result(
                    intention,
                    begin,
                    Outcome::Succeeded,
                    Reason::UserRequested,
                    Some(binding.principal.clone()),
                ),
                binding.clone(),
                operation,
                receipt.clone(),
                refresh_result,
            )
            .map_err(|_| audit_unavailable())?;
        native_logout_state(registry, binding, operation, receipt)?.end = Some(ack);
    }
    // Only real BEGIN/FRefresh/END ACKs reach the caller's local retirement.
    let state = native_logout_state(registry, binding, operation, receipt)?;
    if state.begin.is_none() || state.refresh_result.is_none() || state.end.is_none() {
        return Err(audit_unavailable());
    }
    Ok(())
}

fn prepare_native_logout(
    oidc: &OidcGateway,
    registry: &mut Registry,
    binding: &SessionBinding,
) -> ApiResult<(Uuid, AuthenticationReceiptV1)> {
    let session = registry
        .sessions
        .get_mut(&binding.session_id.to_string())
        .ok_or_else(audit_unavailable)?;
    let pending = session
        .pending_refresh
        .as_mut()
        .ok_or_else(audit_unavailable)?;
    if session.binding != *binding || !session.rotating {
        return Err(conflict());
    }
    if pending.native_logout.is_none() {
        pending.native_logout = Some(NativeLogoutState {
            intention: record(
                oidc,
                Action::Logout,
                binding.session_id,
                &binding.client_id,
                Some(binding.principal.clone()),
                None,
                Uuid::new_v4(),
            ),
            begin: None,
            refresh_result: None,
            end: None,
        });
    }
    let operation = pending.record.operation_id;
    let receipt = pending.receipt.clone();
    // Establish the first issue and all gateway fences before BEGIN is tried.
    retain_native_close_choice(
        registry,
        binding,
        operation,
        &receipt,
        Outcome::Rejected,
        Reason::Revoked,
    )?;
    Ok((operation, receipt))
}

enum NativeLogoutDisposition {
    Recorded,
    AlreadyClosed,
}

// A Close may have committed before its original keeper received the ACK.
// Observe that exact old fact before preparing a new Logout intention. This
// does not accept/audit the new Logout request or grant provider authority.
fn reconcile_native_close_before_logout(
    oidc: &OidcGateway,
    registry: &mut Registry,
    binding: &SessionBinding,
) -> ApiResult<bool> {
    let session = registry
        .sessions
        .get(&binding.session_id.to_string())
        .ok_or_else(audit_unavailable)?;
    let pending = session
        .pending_refresh
        .as_ref()
        .ok_or_else(audit_unavailable)?;
    if binding.kind != SessionKind::NativeCli || session.binding != *binding || !session.rotating {
        return Err(audit_unavailable());
    }
    // Some/ACKNone can include a durable BEGIN whose ACK was lost. Never
    // infer no promise from that state; retain the three-ACK path and L.
    if pending.native_logout.is_some() {
        return Ok(false);
    }
    let Some(choice) = pending.native_close else {
        return Ok(false);
    };
    let record = pending.record.clone();
    let receipt = pending.receipt.clone();
    let current = oidc
        .audit
        .session_current(binding.session_id)
        .map_err(|_| audit_unavailable())?
        .filter(|current| current.binding == *binding)
        .ok_or_else(audit_unavailable)?;
    match current.state {
        SessionState::RefreshPending {
            operation_id,
            intention,
        } if operation_id == record.operation_id && intention == receipt => Ok(false),
        SessionState::Closed { .. } => {
            // CurrentClosed alone is insufficient. On a closed binding Core
            // can return success only for this exact existing Close payload,
            // causal receipt, first choice, generation and fingerprint. A
            // divergent keeper or failed replay leaves ownership untouched.
            let operation = record.operation_id;
            let _final_ack = oidc
                .audit
                .close_session(
                    result(
                        record,
                        receipt.clone(),
                        choice.outcome,
                        choice.reason,
                        Some(binding.principal.clone()),
                    ),
                    binding.generation,
                    binding.access_fingerprint,
                )
                .map_err(|_| audit_unavailable())?;
            retire_native_owner(registry, binding, operation, &receipt);
            Ok(true)
        }
        _ => Err(audit_unavailable()),
    }
}

fn request_native_logout(
    oidc: &OidcGateway,
    registry: &mut Registry,
    binding: &SessionBinding,
) -> ApiResult<NativeLogoutDisposition> {
    if reconcile_native_close_before_logout(oidc, registry, binding)? {
        return Ok(NativeLogoutDisposition::AlreadyClosed);
    }
    let (operation, receipt) = prepare_native_logout(oidc, registry, binding)?;
    close_native_operation(
        oidc,
        registry,
        binding,
        operation,
        &receipt,
        Outcome::Rejected,
        Reason::Revoked,
    )?;
    Ok(NativeLogoutDisposition::Recorded)
}

// Observation of the original native deadlines only. Product callers supply
// Instant::now(); tests can observe a retained deadline without rewriting it.
fn reap_native_at(oidc: &OidcGateway, registry: &mut Registry, now: Instant) -> ApiResult<()> {
    let expired: Vec<_> = registry
        .sessions
        .values()
        .filter_map(|session| {
            if session.binding.kind != SessionKind::NativeCli {
                return None;
            }
            let pending = session.pending_refresh.as_ref()?;
            (now >= pending.deadline).then(|| {
                (
                    session.binding.clone(),
                    pending.record.operation_id,
                    pending.receipt.clone(),
                )
            })
        })
        .collect();
    for (binding, operation, receipt) in expired {
        close_native_operation(
            oidc,
            registry,
            &binding,
            operation,
            &receipt,
            Outcome::Unknown,
            Reason::Interrupted,
        )?;
    }
    let expired: Vec<_> = registry
        .native
        .values()
        .filter_map(|intent| {
            let binding = intent
                .previous
                .as_ref()
                .filter(|binding| binding.kind == SessionKind::NativeCli)?;
            (now.saturating_duration_since(intent.created) >= Duration::from_secs(15)).then(|| {
                (
                    binding.clone(),
                    intent.operation_id,
                    intent.intention.clone(),
                )
            })
        })
        .collect();
    for (binding, operation, receipt) in expired {
        close_native_operation(
            oidc,
            registry,
            &binding,
            operation,
            &receipt.ok_or_else(audit_unavailable)?,
            Outcome::Unknown,
            Reason::Interrupted,
        )?;
    }
    Ok(())
}

fn native_login_expired(entry: &NativeIntent) -> bool {
    entry.created.elapsed() >= Duration::from_secs(300)
}

pub(super) fn reap(oidc: &OidcGateway, registry: &mut Registry) -> ApiResult<()> {
    let expired: Vec<_> = registry
        .exchanging
        .iter()
        .filter(|(_, entry)| entry.created.elapsed() >= Duration::from_secs(35))
        .map(|(id, _)| *id)
        .collect();
    for id in expired {
        if let Some(entry) = registry.exchanging.remove(&id)
            && let Some(session) = registry.sessions.remove(&entry.session_id.to_string())
        {
            close_record(oidc, &session, Action::Expiration, Reason::Revoked)?;
        }
    }
    // Unverified attempts release their volatile budget only. An installed
    // session is handled above by its exchange marker or below by its lifetime.
    registry.transactions.retain(|_, entry| {
        entry.created.elapsed() < Duration::from_secs(oidc.config.provider.limits.pkce_ttl_seconds)
    });
    registry
        .deliveries
        .retain(|_, entry| entry.created.elapsed() < Duration::from_secs(30));
    reap_native_at(oidc, registry, oidc.admission_now())?;
    let expired: Vec<_> = registry
        .native
        .iter()
        .filter(|(_, entry)| match &entry.previous {
            Some(binding) => {
                oidc.refresh_now(binding.kind)
                    .saturating_duration_since(entry.created)
                    >= Duration::from_secs(15)
            }
            None => native_login_expired(entry),
        })
        .map(|(id, _)| *id)
        .collect();
    for id in expired {
        if let Some(entry) = registry.native.get(&id)
            && let Some(binding) = entry
                .previous
                .as_ref()
                .filter(|binding| binding.kind == SessionKind::NativeCli)
        {
            let binding = binding.clone();
            let operation = entry.operation_id;
            let receipt = entry.intention.clone().ok_or_else(audit_unavailable)?;
            close_native_operation(
                oidc,
                registry,
                &binding,
                operation,
                &receipt,
                Outcome::Unknown,
                Reason::Interrupted,
            )?;
            continue;
        }
        if let Some(entry) = registry.native.remove(&id) {
            let previous = entry.previous.clone();
            if let Some(binding) = previous {
                let receipt = entry.intention.clone().ok_or_else(audit_unavailable)?;
                registry.sessions.remove(&binding.session_id.to_string());
                oidc.audit
                    .close_session(
                        result(
                            native_record(oidc, &entry),
                            receipt,
                            Outcome::Unknown,
                            Reason::Interrupted,
                            Some(binding.principal.clone()),
                        ),
                        binding.generation,
                        binding.access_fingerprint,
                    )
                    .map_err(audit_failure)?;
            }
        }
    }
    let abandoned: Vec<_> = registry
        .sessions
        .iter()
        .filter(|(_, session)| {
            session.rotating
                && session.pending_refresh.as_ref().is_none_or(|pending| {
                    oidc.refresh_now(session.binding.kind) >= pending.deadline
                })
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in abandoned {
        if let Some(session) = registry.sessions.get(&id)
            && session.binding.kind == SessionKind::NativeCli
        {
            let binding = session.binding.clone();
            let pending = session
                .pending_refresh
                .as_ref()
                .ok_or_else(audit_unavailable)?;
            let operation = pending.record.operation_id;
            let receipt = pending.receipt.clone();
            close_native_operation(
                oidc,
                registry,
                &binding,
                operation,
                &receipt,
                Outcome::Unknown,
                Reason::Interrupted,
            )?;
            continue;
        }
        if let Some(session) = registry.sessions.remove(&id) {
            registry
                .native
                .retain(|_, intent| intent.session_id != session.binding.session_id);
            let pending = session.pending_refresh.ok_or_else(audit_unavailable)?;
            oidc.audit
                .close_session(
                    result(
                        pending.record,
                        pending.receipt,
                        Outcome::Unknown,
                        Reason::Interrupted,
                        Some(session.binding.principal.clone()),
                    ),
                    session.binding.generation,
                    session.binding.access_fingerprint,
                )
                .map_err(audit_failure)?;
        }
    }
    let now = chrono::Utc::now().timestamp();
    let expired: Vec<_> = registry
        .sessions
        .iter()
        .filter(|(_, session)| {
            session.binding.expires_at_unix_seconds <= now
                || session.proof.deadline <= Instant::now()
                || session.created.elapsed() >= SESSION_MAX_AGE
                || session.used.elapsed() >= SESSION_IDLE
        })
        .filter(|(_, session)| !session.rotating)
        .map(|(id, _)| id.clone())
        .collect();
    for id in expired {
        if let Some(session) = registry.sessions.remove(&id) {
            close_record(oidc, &session, Action::Expiration, Reason::Expired)?;
        }
    }
    Ok(())
}

pub(super) async fn start(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Response> {
    let oidc = configured(&state)?;
    web(&oidc, request.headers())?;
    if request.uri().query().is_some() {
        return Err(invalid_request());
    }
    correlation_cookie(request.headers(), oidc.secure_cookie())?;
    let caller_bucket = anonymous_caller_bucket(&request);
    let body: Version = json_body(request).await?;
    if body.version != 1 {
        return Err(invalid_request());
    }
    let tx = Uuid::new_v4();
    let operation = Uuid::new_v4();
    let session = Uuid::new_v4();
    let preparation = Arc::clone(&oidc);
    let (fresh_cookie, correlation_token, key) = state
        .blocking_identity(move |state| {
            let oidc = preparation;
            let fresh_cookie =
                hex::encode(crate::identity::random_bytes().map_err(|_| audit_unavailable())?);
            let correlation_token =
                hex::encode(crate::identity::random_bytes().map_err(|_| audit_unavailable())?);
            let key = raw_digest(&fresh_cookie);
            let expected_correlation_token = raw_digest(&correlation_token);
            if state.owned_human.is_some() {
                sweep_expired_owned(&state, &oidc, &SettleScope::Every);
            }
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            if state.owned_human.is_some() {
                let expired: Vec<_> = registry
                    .exchanging
                    .iter()
                    .filter(|(_, entry)| entry.created.elapsed() >= Duration::from_secs(35))
                    .map(|(id, _)| *id)
                    .collect();
                for id in expired {
                    if let Some(entry) = registry.exchanging.remove(&id)
                        && let Some(session) =
                            registry.sessions.remove(&entry.session_id.to_string())
                    {
                        let debt = OwnedCloseDebt::new(
                            &oidc,
                            session.binding,
                            CloseKind::Expired,
                            session.capacity_tenant,
                        );
                        owe_owned_close(&mut registry, debt);
                    }
                }
                registry.transactions.retain(|_, entry| {
                    entry.created.elapsed()
                        < Duration::from_secs(oidc.config.provider.limits.pkce_ttl_seconds)
                });
                registry
                    .deliveries
                    .retain(|_, entry| entry.created.elapsed() < Duration::from_secs(30));
            } else {
                reap(&oidc, &mut registry)?;
            }
            if registry.transactions.contains_key(&key)
                || registry.deliveries.contains_key(&key)
                || registry.exchanging.contains_key(&key)
            {
                return Err(conflict());
            }
            let admission_order =
                reserve_anonymous(&oidc, &mut registry, AnonymousChannel::Web, caller_bucket)?;
            // A caller-created correlation cookie is ignored and replaced.
            // The durable intention is created only by install after verification.
            registry.transactions.insert(
                key,
                BrowserTransaction {
                    pending: None,
                    expected_state: [0; 32],
                    expected_correlation_token,
                    transaction_id: tx,
                    operation_id: operation,
                    session_id: session,
                    created: Instant::now(),
                    admission_order,
                    caller_bucket,
                },
            );
            Ok((fresh_cookie, correlation_token, key))
        })
        .await?;
    let pending = async {
        oidc.provider.ensure_ready().await?;
        oidc.provider
            .begin_login(OidcClientKind::Web, &oidc.config.provider.web_redirect_uri)
            .await
    }
    .await;
    state
        .blocking_identity(move |_state| {
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            match pending {
                Ok(pending) => {
                    let url = pending.authorization_url().to_owned();
                    let Some(state) = reqwest::Url::parse(&url).ok().and_then(|url| {
                        url.query_pairs()
                            .find(|(key, _)| key == "state")
                            .map(|(_, value)| value.into_owned())
                    }) else {
                        if registry
                            .transactions
                            .get(&key)
                            .is_some_and(|entry| entry.transaction_id == tx)
                        {
                            registry.transactions.remove(&key);
                        }
                        return Err(invalid_request());
                    };
                    let entry = registry
                        .transactions
                        .get_mut(&key)
                        .filter(|entry| {
                            entry.transaction_id == tx
                                && entry.created.elapsed()
                                    < Duration::from_secs(
                                        oidc.config.provider.limits.pkce_ttl_seconds,
                                    )
                        })
                        .ok_or_else(conflict)?;
                    entry.expected_state = raw_digest(&state);
                    entry.pending = Some(pending);
                    let mut response = Json(json!({
                        "version": 1,
                        "authorization_url": url,
                        "correlation_token": correlation_token
                    }))
                    .into_response();
                    response.headers_mut().insert(
                        header::SET_COOKIE,
                        HeaderValue::from_str(&cookie(&fresh_cookie, oidc.secure_cookie(), false))
                            .map_err(|_| invalid_request())?,
                    );
                    Ok(response)
                }
                Err(error) => {
                    if registry
                        .transactions
                        .get(&key)
                        .is_some_and(|entry| entry.transaction_id == tx)
                    {
                        registry.transactions.remove(&key);
                    }
                    Err(provider_error(error))
                }
            }
        })
        .await
}

pub(super) async fn callback(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Response> {
    let oidc = configured(&state)?;
    let correlation =
        correlation_cookie(request.headers(), oidc.secure_cookie())?.ok_or_else(invalid_request)?;
    let key = raw_digest(&correlation);
    let query = request
        .uri()
        .query()
        .filter(|query| query.len() <= 4096)
        .ok_or_else(invalid_request)?;
    let mut params = HashMap::new();
    for (name, value) in reqwest::Url::parse(&format!("http://127.0.0.1/?{query}"))
        .map_err(|_| invalid_request())?
        .query_pairs()
    {
        if ![
            "state",
            "code",
            "error",
            "error_description",
            "error_uri",
            "session_state",
            "iss",
        ]
        .contains(&name.as_ref())
            || value.len() > 2048
            || params
                .insert(name.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(invalid_request());
        }
    }
    let state_value = params
        .get("state")
        .filter(|value| safe_text(value, 256))
        .ok_or_else(invalid_request)?;
    let expected_state = raw_digest(state_value);
    let preparation = Arc::clone(&oidc);
    let transaction = state
        .blocking_identity(move |_state| {
            let oidc = preparation;
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            let entry = registry.transactions.get(&key).ok_or_else(conflict)?;
            if entry.pending.is_none() || entry.expected_state != expected_state {
                return Err(invalid_request());
            }
            let transaction = registry.transactions.remove(&key).ok_or_else(conflict)?;
            registry.exchanging.insert(
                key,
                ExchangeMarker {
                    transaction_id: transaction.transaction_id,
                    session_id: transaction.session_id,
                    expected_correlation_token: transaction.expected_correlation_token,
                    created: Instant::now(),
                },
            );
            Ok(transaction)
        })
        .await?;
    let record = transaction_record(&oidc, &transaction);
    let expired = transaction.created.elapsed()
        >= Duration::from_secs(oidc.config.provider.limits.pkce_ttl_seconds);
    let valid = params
        .get("iss")
        .is_none_or(|issuer| issuer == &oidc.config.provider.issuer)
        && params.contains_key("code") != params.contains_key("error")
        && params.get("code").is_none_or(|code| safe_text(code, 2048));
    let outcome = if expired || !valid || params.contains_key("error") {
        Delivery::Error(if expired {
            "credential_expired"
        } else {
            "login_cancelled"
        })
    } else {
        let pending = transaction.pending.ok_or_else(conflict)?;
        match oidc
            .provider
            .complete_login(pending, &params["code"], state_value)
            .await
        {
            Ok(login) => {
                let (access, tokens, logout) = login.into_session_parts();
                let transaction_id = transaction.transaction_id;
                let install_epoch = match &state.owned_human {
                    Some(owned) => match owned.authentication_write_epoch_for_transition().await {
                        Ok(epoch) => Ok(Some(epoch)),
                        Err(human_sources::WriteEpochUnavailable::Busy) => {
                            Err(human_sources::busy())
                        }
                        Err(human_sources::WriteEpochUnavailable::Unavailable) => {
                            Err(human_sources::unavailable())
                        }
                    },
                    None => Ok(None),
                };
                let installed = match install_epoch {
                    Ok(install_epoch) => {
                        state
                            .blocking_identity(move |state| {
                                let oidc = configured(&state)?;
                                let installed = install_until_with(
                                    &state,
                                    &oidc,
                                    NewAdmission {
                                        record,
                                        access,
                                        raw: tokens.access_token(),
                                        refresh: tokens.refresh_token(),
                                        logout_context: logout,
                                        kind: SessionKind::WebPkce,
                                        browser_transaction: Some((key, transaction_id)),
                                    },
                                    None,
                                    install_epoch,
                                );
                                installed.and_then(|binding| delivery(&binding, tokens))
                            })
                            .await
                    }
                    Err(error) => Err(error),
                };
                match installed {
                    Ok(tokens) => Delivery::Tokens(tokens),
                    Err((_, Json(error))) => Delivery::Error(
                        error["error"]["code"]
                            .as_str()
                            .and_then(safe_code)
                            .unwrap_or("identity_unavailable"),
                    ),
                }
            }
            Err(error) => Delivery::Error(if matches!(error, OidcError::TransportUnavailable) {
                "provider_unavailable"
            } else {
                "credential_invalid"
            }),
        }
    };
    state
        .blocking_identity(move |_state| {
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            let exchange = registry
                .exchanging
                .remove(&key)
                .filter(|entry| entry.transaction_id == transaction.transaction_id)
                .ok_or_else(conflict)?;
            if registry.deliveries.contains_key(&key) {
                return Err(conflict());
            }
            registry.deliveries.insert(
                key,
                PendingDelivery {
                    result: outcome,
                    expected_correlation_token: exchange.expected_correlation_token,
                    created: Instant::now(),
                },
            );
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::SEE_OTHER;
            response.headers_mut().insert(
                header::LOCATION,
                HeaderValue::from_static("/auth/oidc/complete"),
            );
            Ok(response)
        })
        .await
}
fn safe_code(code: &str) -> Option<&'static str> {
    match code {
        "audit_unavailable" => Some("audit_unavailable"),
        "permission_denied" => Some("permission_denied"),
        "session_conflict" => Some("session_conflict"),
        "capacity_exhausted" => Some("capacity_exhausted"),
        "authentication_subject_capacity_exhausted" => {
            Some("authentication_subject_capacity_exhausted")
        }
        "credential_invalid" => Some("credential_invalid"),
        _ => None,
    }
}
pub(super) async fn tokens(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Response> {
    let oidc = configured(&state)?;
    web(&oidc, request.headers())?;
    if request.uri().query().is_some() {
        return Err(invalid_request());
    }
    let correlation =
        correlation_cookie(request.headers(), oidc.secure_cookie())?.ok_or_else(invalid_request)?;
    let key = raw_digest(&correlation);
    let body: TokensRequest = json_body(request).await?;
    if body.version != 1 || !hex_digest(&body.correlation_token) {
        return Err(invalid_request());
    }
    let presented_token = raw_digest(&body.correlation_token);
    state
        .blocking_identity(move |_state| {
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            let entry = registry.deliveries.get(&key).ok_or_else(conflict)?;
            // Constant-time equality via subtle::ConstantTimeEq (CtOutput).
            if hmac::digest::CtOutput::<Sha256>::new(presented_token.into())
                != hmac::digest::CtOutput::<Sha256>::new(entry.expected_correlation_token.into())
            {
                return Err(credential_invalid());
            }
            let entry = registry.deliveries.remove(&key).ok_or_else(conflict)?;
            let mut response = if entry.created.elapsed() >= Duration::from_secs(30) {
                credential_invalid().into_response()
            } else {
                match entry.result {
                    Delivery::Tokens(tokens) => Json(tokens).into_response(),
                    Delivery::Error(code) => human::failure(
                        if code == "permission_denied" {
                            StatusCode::FORBIDDEN
                        } else if code == "audit_unavailable" {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else if code == "authentication_subject_capacity_exhausted" {
                            StatusCode::TOO_MANY_REQUESTS
                        } else {
                            StatusCode::UNAUTHORIZED
                        },
                        code,
                        "The correlated login did not establish an authorized session.",
                        if code == "authentication_subject_capacity_exhausted" {
                            "contact_operator"
                        } else {
                            "authenticate"
                        },
                    )
                    .into_response(),
                }
            };
            response.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&cookie("", oidc.secure_cookie(), true))
                    .map_err(|_| invalid_request())?,
            );
            Ok(response)
        })
        .await
}

pub(super) async fn native_intent(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<Value>> {
    let oidc = configured(&state)?;
    native(request.headers())?;
    let bearer = human_bearer(request.headers()).map(str::to_owned);
    let caller_bucket = anonymous_caller_bucket(&request);
    let body: NativeRequest = json_body(request).await?;
    if body.version != 1 {
        return Err(invalid_request());
    }
    state
        .blocking_identity(move |state| {
            if let Some(owned) = &state.owned_human {
                if matches!(&body.action, NativeAction::Refresh { .. }) {
                    return Err(human_sources::unavailable());
                }
                return owned.with_verified_authentication(|| {
                    native_intent_sync(&state, oidc, bearer, caller_bucket, body)
                });
            }
            native_intent_sync(&state, oidc, bearer, caller_bucket, body)
        })
        .await
}
fn native_intent_sync(
    state: &GatewayState,
    oidc: Arc<OidcGateway>,
    bearer: Option<String>,
    caller_bucket: [u8; 16],
    body: NativeRequest,
) -> ApiResult<Json<Value>> {
    match body.action {
        NativeAction::Login => {
            let intent_id = Uuid::new_v4();
            let session_id = Uuid::new_v4();
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            if state.owned_human.is_some() {
                // This profile admits only unverified login tickets. Session
                // expiry and refresh require their own durable Auth5 writers.
                registry
                    .native
                    .retain(|_, entry| entry.previous.is_some() || !native_login_expired(entry));
            } else {
                reap(&oidc, &mut registry)?;
            }
            let admission_order = reserve_anonymous(
                &oidc,
                &mut registry,
                AnonymousChannel::Native,
                caller_bucket,
            )?;
            registry.native.insert(
                intent_id,
                NativeIntent {
                    session_id,
                    operation_id: intent_id,
                    intention: None,
                    action: Action::SessionAdmission,
                    previous: None,
                    created: Instant::now(),
                    admission_order,
                    caller_bucket,
                    native_close: None,
                    registry_tenant: None,
                },
            );
            Ok(Json(
                json!({"version":1,"intent_id":intent_id,"expires_at":expiry(chrono::Utc::now().timestamp()+300)}),
            ))
        }
        NativeAction::Refresh {
            authentication_id,
            generation,
        } => {
            if state.owned_human.is_some() {
                // No owned Auth5 writer serves a native refresh yet. Refusing it
                // before any registry change keeps every owned session out of
                // the rotating and pending states, so a logout never waits.
                return Err(human_sources::unavailable());
            }
            let raw = bearer.ok_or_else(credential_invalid)?;
            human::reject_control_collision(state, &raw, None)?;
            if state.credential_index.lookup(&raw).is_some() {
                return Err(credential_invalid());
            }
            let mut previous = begin_refresh(
                state,
                &oidc,
                &raw,
                authentication_id,
                generation,
                SessionKind::NativeCli,
                None,
            )?;
            let intent_id = previous.record.operation_id;
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            if registry
                .sessions
                .get(&authentication_id.to_string())
                .is_none_or(|session| {
                    session.binding != previous.binding
                        || !session.rotating
                        || session.pending_refresh.as_ref().is_none_or(|pending| {
                            pending.native_close.is_some()
                                || pending.record.operation_id != intent_id
                                || pending.receipt != previous.receipt
                        })
                })
            {
                return Err(conflict());
            }
            // Sample UTC before the monotonic remainder and round down; lock
            // or processing time cannot extend the published ticket lifetime.
            let now = chrono::Utc::now().timestamp();
            let remaining = previous
                .completion_deadline
                .and_then(|deadline| deadline.checked_duration_since(oidc.admission_now()))
                .filter(|remaining| remaining.as_secs() > 0)
                .ok_or_else(credential_invalid)?;
            let expires_at = expiry(now.saturating_add(remaining.as_secs() as i64));
            let registry_tenant = registry
                .sessions
                .get(&authentication_id.to_string())
                .and_then(|session| session.pending_refresh.as_ref())
                .ok_or_else(audit_unavailable)?
                .registry_tenant;
            registry.native.insert(
                intent_id,
                NativeIntent {
                    session_id: authentication_id,
                    operation_id: intent_id,
                    intention: Some(previous.receipt.clone()),
                    action: Action::Refresh,
                    previous: Some(previous.binding.clone()),
                    created: previous.created,
                    admission_order: 0,
                    caller_bucket: [0u8; 16],
                    native_close: None,
                    registry_tenant,
                },
            );
            previous.cancel_on_drop = false;
            Ok(Json(
                json!({"version":1,"intent_id":intent_id,"expires_at":expires_at}),
            ))
        }
        NativeAction::Finish { intent_id, outcome } => {
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            let entry = registry.native.get(&intent_id).ok_or_else(conflict)?;
            if let Some(binding) = &entry.previous {
                if state.owned_human.is_some() {
                    return Err(human_sources::unavailable());
                }
                let raw = bearer.ok_or_else(credential_invalid)?;
                if Fingerprint::access_token(&raw) != binding.access_fingerprint
                    || oidc
                        .refresh_now(binding.kind)
                        .saturating_duration_since(entry.created)
                        >= Duration::from_secs(15)
                {
                    return Err(credential_invalid());
                }
            } else if native_login_expired(entry) {
                return Err(conflict());
            }
            if let Some(binding) = entry
                .previous
                .as_ref()
                .filter(|binding| binding.kind == SessionKind::NativeCli)
            {
                let binding = binding.clone();
                let operation = entry.operation_id;
                let receipt = entry.intention.clone().ok_or_else(audit_unavailable)?;
                close_native_operation(
                    &oidc,
                    &mut registry,
                    &binding,
                    operation,
                    &receipt,
                    Outcome::Unknown,
                    Reason::Interrupted,
                )?;
                return Ok(Json(json!({"version":1,"status":"finished"})));
            }
            let entry = registry.native.remove(&intent_id).ok_or_else(conflict)?;
            let _declared_outcome = match outcome {
                NativeOutcome::Cancelled => "cancelled",
                NativeOutcome::Failed => "failed",
            };
            let record = native_record(&oidc, &entry);
            if let Some(binding) = &entry.previous {
                let receipt = entry.intention.ok_or_else(audit_unavailable)?;
                registry.sessions.remove(&binding.session_id.to_string());
                oidc.audit
                    .close_session(
                        result(
                            record,
                            receipt,
                            Outcome::Unknown,
                            Reason::Interrupted,
                            Some(binding.principal.clone()),
                        ),
                        binding.generation,
                        binding.access_fingerprint,
                    )
                    .map_err(audit_failure)?;
            }
            Ok(Json(json!({"version":1,"status":"finished"})))
        }
    }
}
pub(super) async fn admit(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let oidc = configured(&state)?;
    native(request.headers())?;
    let raw = human_bearer(request.headers())
        .ok_or_else(credential_invalid)?
        .to_owned();
    let body: Admission = json_body(request).await?;
    if body.version != 1 {
        return Err(invalid_request());
    }
    let preparation = Arc::clone(&oidc);
    let intent = state
        .blocking_identity(move |state| {
            let take_intent = || {
                let mut registry = preparation
                    .registry
                    .lock()
                    .map_err(|_| audit_unavailable())?;
                let entry = registry.native.get(&body.intent_id).ok_or_else(conflict)?;
                if entry.action != Action::SessionAdmission
                    || entry.previous.is_some()
                    || native_login_expired(entry)
                {
                    return Err(conflict());
                }
                registry.native.remove(&body.intent_id).ok_or_else(conflict)
            };
            match &state.owned_human {
                Some(owned) => owned.with_verified_authentication(take_intent),
                None => take_intent(),
            }
        })
        .await?;
    let record = native_record(&oidc, &intent);
    let deadline = intent.created + Duration::from_secs(300);
    let access = match oidc.provider.verify_access(&raw).await {
        Ok(access) if access.client_id() == oidc.config.provider.cli_client_id => access,
        Ok(_) => return Err(credential_invalid()),
        Err(error) => return Err(provider_error(error)),
    };
    let install_epoch = match &state.owned_human {
        Some(owned) => Some(
            owned
                .authentication_write_epoch_for_transition()
                .await
                .map_err(|cause| match cause {
                    human_sources::WriteEpochUnavailable::Busy => human_sources::busy(),
                    human_sources::WriteEpochUnavailable::Unavailable => {
                        human_sources::unavailable()
                    }
                })?,
        ),
        None => None,
    };
    state
        .blocking_identity(move |state| {
            if Instant::now() >= deadline {
                return Err(conflict());
            }
            let binding = install_until_with(
                &state,
                &oidc,
                NewAdmission {
                    record,
                    access,
                    raw: &raw,
                    refresh: None,
                    logout_context: None,
                    kind: SessionKind::NativeCli,
                    browser_transaction: None,
                },
                Some(deadline),
                install_epoch,
            )?;
            Ok((StatusCode::CREATED, Json(session_dto(&binding))))
        })
        .await
}

struct RefreshOperation {
    record: AuthenticationRecordV1,
    receipt: AuthenticationReceiptV1,
    binding: SessionBinding,
    access: Arc<VerifiedAccess>,
    maximum_expiry: i64,
    completion_deadline: Option<Instant>,
    created: Instant,
    owner: std::sync::Weak<OidcGateway>,
    owned_human: Option<std::sync::Weak<human_sources::OwnedHumanGateway>>,
    cancel_on_drop: bool,
    cleanup: Option<store_io::CleanupReservation>,
    inline_cleanup: bool,
}
impl RefreshOperation {
    fn into_async(mut self) -> Self {
        self.inline_cleanup = false;
        self
    }
    fn enter_blocking(&mut self) {
        self.inline_cleanup = true;
    }
}
async fn complete_refresh<T, F>(
    state: &GatewayState,
    mut operation: RefreshOperation,
    completion: F,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(GatewayState, &RefreshOperation) -> ApiResult<T> + Send + 'static,
{
    // This obligation was reserved before refresh_pending/intent removal. Its
    // completion must not reacquire a lane that could refuse its terminal write.
    let reservation = operation.cleanup.take().ok_or_else(audit_unavailable)?;
    let state = state.clone();
    reservation
        .dispatch(move || {
            operation.enter_blocking();
            completion(state, &operation)
        })
        .await
        .map_err(|_| audit_unavailable())?
}
// No destructor on this payload: rejecting a queued task during shutdown must
// never execute SQLite on the thread that drops that task.
struct RefreshCleanup {
    record: AuthenticationRecordV1,
    receipt: AuthenticationReceiptV1,
    binding: SessionBinding,
    owner: std::sync::Weak<OidcGateway>,
    owned_human: Option<std::sync::Weak<human_sources::OwnedHumanGateway>>,
}
impl RefreshCleanup {
    fn run(self) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        let owned_gateway = self.owned_human.as_ref().and_then(std::sync::Weak::upgrade);
        let removed_session = {
            let Ok(mut registry) = owner.registry.lock() else {
                return;
            };
            let matches = registry
                .sessions
                .get(&self.binding.session_id.to_string())
                .is_some_and(|session| {
                    session.binding == self.binding
                        && session.rotating
                        && session.pending_refresh.as_ref().is_some_and(|pending| {
                            pending.record.operation_id == self.record.operation_id
                                && pending.receipt == self.receipt
                        })
                });
            if !matches {
                return;
            }
            if self.owned_human.is_none() && self.binding.kind == SessionKind::NativeCli {
                let _ = close_native_operation(
                    &owner,
                    &mut registry,
                    &self.binding,
                    self.record.operation_id,
                    &self.receipt,
                    Outcome::Unknown,
                    Reason::Interrupted,
                );
                return;
            }
            let removed = registry
                .sessions
                .remove(&self.binding.session_id.to_string());
            registry.native.retain(|_, intent| {
                intent.session_id != self.binding.session_id
                    || intent.operation_id != self.record.operation_id
            });
            if let Some(session) = &removed
                && self.owned_human.is_some()
            {
                let debt = OwnedCloseDebt::new(
                    &owner,
                    session.binding.clone(),
                    CloseKind::Interrupted,
                    session.capacity_tenant,
                );
                owe_owned_close(&mut registry, debt);
            }
            removed
        };
        if let Some(session) = removed_session {
            if let Some(owned) = owned_gateway {
                if let Ok(write) = owned.try_authentication_write() {
                    let close_res = owner.audit.close_session_owned(
                        &write.epoch,
                        write.source,
                        result(
                            self.record.clone(),
                            self.receipt.clone(),
                            Outcome::Unknown,
                            Reason::Interrupted,
                            Some(self.binding.principal.clone()),
                        ),
                        self.binding.generation,
                        self.binding.access_fingerprint,
                    );
                    if close_res.is_ok()
                        && write.check().is_ok()
                        && let Ok(mut registry) = owner.registry.lock()
                    {
                        registry
                            .owned_close_debt
                            .retain(|entry| entry.binding.session_id != session.binding.session_id);
                    }
                }
            } else if self.owned_human.is_none() {
                // Cancellation cannot return an audit error to the dropped future.
                // Private authority is already gone even if this terminal write fails.
                let _ = owner.audit.close_session(
                    result(
                        self.record.clone(),
                        self.receipt.clone(),
                        Outcome::Unknown,
                        Reason::Interrupted,
                        Some(self.binding.principal.clone()),
                    ),
                    self.binding.generation,
                    self.binding.access_fingerprint,
                );
            }
        }
    }
}
impl Drop for RefreshOperation {
    fn drop(&mut self) {
        if !self.cancel_on_drop {
            return;
        }
        let payload = RefreshCleanup {
            record: self.record.clone(),
            receipt: self.receipt.clone(),
            binding: self.binding.clone(),
            owner: self.owner.clone(),
            owned_human: self.owned_human.clone(),
        };
        if self.inline_cleanup {
            // Only private synchronous preparation/completion segments use this
            // mode. Crossing back to the HTTP future calls into_async first.
            payload.run();
        } else if let Some(reservation) = self.cleanup.take() {
            let _task = reservation.dispatch(move || payload.run());
        }
    }
}
fn begin_refresh(
    state: &GatewayState,
    oidc: &Arc<OidcGateway>,
    raw: &str,
    id: Uuid,
    generation: u32,
    kind: SessionKind,
    refresh: Option<&str>,
) -> ApiResult<RefreshOperation> {
    begin_refresh_with(state, oidc, raw, id, generation, kind, refresh, None)
}
#[allow(clippy::too_many_arguments)]
fn begin_refresh_with(
    state: &GatewayState,
    oidc: &Arc<OidcGateway>,
    raw: &str,
    id: Uuid,
    generation: u32,
    kind: SessionKind,
    refresh: Option<&str>,
    epoch: Option<crate::human_authority::HumanSourcesWriteEpoch>,
) -> ApiResult<RefreshOperation> {
    let cleanup = if kind == SessionKind::NativeCli {
        None
    } else {
        Some(store_io::CleanupReservation::reserve(&oidc.cleanup_slots)?)
    };
    let owned_write = if let Some(owned) = &state.owned_human {
        let write = match epoch {
            Some(epoch) => owned.authentication_write_with(epoch)?,
            None => owned.authentication_write()?,
        };
        sweep_expired_owned(state, oidc, &SettleScope::Every);
        settle_owned_close_debt(oidc, &write, SettleScope::Every, SETTLE_LIMIT);
        Some(write)
    } else {
        None
    };
    let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
    if owned_write.is_none() {
        reap(oidc, &mut registry)?;
    }
    let session = registry
        .sessions
        .get(&id.to_string())
        .ok_or_else(credential_invalid)?;
    if session.binding.kind != kind
        || session.proof.digest != raw_digest(raw)
        || session.binding.access_fingerprint != Fingerprint::access_token(raw)
        || session.binding.expires_at_unix_seconds <= chrono::Utc::now().timestamp()
        || session.proof.deadline <= Instant::now()
    {
        return Err(credential_invalid());
    }
    if session.binding.generation != generation || session.rotating {
        return Err(conflict());
    }
    if generation == u32::MAX {
        let session = registry
            .sessions
            .remove(&id.to_string())
            .ok_or_else(credential_invalid)?;
        if let Some(write) = owned_write.as_ref() {
            let debt = OwnedCloseDebt::new(
                oidc,
                session.binding.clone(),
                CloseKind::Expired,
                session.capacity_tenant,
            );
            let intention = debt.intention.clone();
            owe_owned_close(&mut registry, debt);
            drop(registry);
            state.human.retire_oidc_contexts(&session.proof);
            if settle_owned_close(
                oidc,
                write,
                &session.binding,
                &intention,
                CloseKind::Expired,
            )
            .is_ok_and(|settled| settled)
                && write.check().is_ok()
            {
                retire_owned_close(oidc, intention.operation_id);
            }
        } else {
            close_record(oidc, &session, Action::Expiration, Reason::Revoked)?;
        }
        return Err(credential_invalid());
    }
    if kind == SessionKind::WebPkce
        && refresh.map(Fingerprint::refresh_token) != session.binding.refresh_fingerprint
    {
        return Err(credential_invalid());
    }
    if owned_write.is_none() {
        oidc.active_binding(&session.binding)?;
    }
    let native_window = if kind == SessionKind::NativeCli {
        Some(native_start_window(oidc, &registry, session)?)
    } else {
        None
    };
    let cleanup = match cleanup {
        Some(cleanup) => cleanup,
        None => store_io::CleanupReservation::reserve(&oidc.cleanup_slots)?,
    };
    let record = record(
        oidc,
        Action::Refresh,
        id,
        &session.binding.client_id,
        Some(session.binding.principal.clone()),
        None,
        Uuid::new_v4(),
    );
    // Still the exact original session under the same lock. No await/provider
    // verification occurs between proof, budget and the durable admission.
    let session = registry
        .sessions
        .get_mut(&id.to_string())
        .ok_or_else(credential_invalid)?;
    let pending = if let Some(write) = owned_write.as_ref() {
        oidc.audit
            .refresh_pending_owned(
                &write.epoch,
                write.source,
                record.clone(),
                generation,
                session.binding.access_fingerprint,
            )
            .map_err(audit_failure)?
    } else {
        oidc.audit
            .refresh_pending(
                record.clone(),
                generation,
                session.binding.access_fingerprint,
            )
            .map_err(audit_failure)?
    };
    if !pending.inserted {
        return Err(conflict());
    }
    let created = oidc.refresh_now(kind);
    let deadline = created
        + if kind == SessionKind::NativeCli {
            Duration::from_secs(15)
        } else {
            Duration::from_millis(oidc.config.provider.limits.request_timeout_ms)
        };
    session.rotating = true;
    session.pending_refresh = Some(PendingRefresh {
        record: record.clone(),
        receipt: pending.receipt.clone(),
        deadline,
        native_close: None,
        native_logout: None,
        registry_tenant: native_window
            .as_ref()
            .and_then(|admission| admission.tenant),
    });
    let operation = RefreshOperation {
        record,
        receipt: pending.receipt,
        binding: session.binding.clone(),
        access: session.access.clone(),
        maximum_expiry: session.maximum_expiry,
        completion_deadline: Some(deadline),
        created,
        owner: Arc::downgrade(oidc),
        owned_human: state.owned_human.as_ref().map(Arc::downgrade),
        cancel_on_drop: true,
        cleanup: Some(cleanup),
        inline_cleanup: true,
    };
    // Admission refusal leaves counters untouched. Pending ownership is
    // installed before another request can acquire the registry mutex.
    if let Some(admission) = native_window {
        registry.rate = Some(admission.window);
    }
    Ok(operation)
}
fn fail_refresh(
    state: &GatewayState,
    oidc: &OidcGateway,
    operation: &RefreshOperation,
    outcome: Outcome,
    reason: Reason,
) -> ApiResult<()> {
    if let Some(owned) = &state.owned_human {
        let removed = {
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            let removed = if registry
                .sessions
                .get(&operation.binding.session_id.to_string())
                .is_some_and(|session| session.binding == operation.binding)
            {
                registry
                    .sessions
                    .remove(&operation.binding.session_id.to_string())
            } else {
                None
            };
            if let Some(session) = &removed {
                let debt = OwnedCloseDebt::new(
                    oidc,
                    session.binding.clone(),
                    CloseKind::Interrupted,
                    session.capacity_tenant,
                );
                owe_owned_close(&mut registry, debt);
            }
            removed
        };
        if let Some(session) = &removed {
            state.human.retire_oidc_contexts(&session.proof);
        }
        let write = owned.authentication_write()?;
        oidc.audit
            .close_session_owned(
                &write.epoch,
                write.source,
                result(
                    operation.record.clone(),
                    operation.receipt.clone(),
                    outcome,
                    reason,
                    Some(operation.binding.principal.clone()),
                ),
                operation.binding.generation,
                operation.binding.access_fingerprint,
            )
            .map_err(audit_failure)?;
        write.check()?;
        if let Ok(mut registry) = oidc.registry.lock() {
            registry
                .owned_close_debt
                .retain(|entry| entry.binding.session_id != operation.binding.session_id);
        }
        return Ok(());
    }
    let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
    if operation.binding.kind == SessionKind::NativeCli {
        return close_native_operation(
            oidc,
            &mut registry,
            &operation.binding,
            operation.record.operation_id,
            &operation.receipt,
            outcome,
            reason,
        );
    }
    if registry
        .sessions
        .get(&operation.binding.session_id.to_string())
        .is_some_and(|session| session.binding == operation.binding)
    {
        registry
            .sessions
            .remove(&operation.binding.session_id.to_string());
    }
    oidc.audit
        .close_session(
            result(
                operation.record.clone(),
                operation.receipt.clone(),
                outcome,
                reason,
                Some(operation.binding.principal.clone()),
            ),
            operation.binding.generation,
            operation.binding.access_fingerprint,
        )
        .map_err(audit_failure)?;
    Ok(())
}
struct RotatedAccess<'a> {
    access: VerifiedAccess,
    raw: &'a str,
    refresh: Option<&'a str>,
    logout: Option<OidcLogoutContext>,
}
fn install_rotation(
    state: &GatewayState,
    oidc: &OidcGateway,
    operation: &RefreshOperation,
    rotated: RotatedAccess<'_>,
) -> ApiResult<SessionBinding> {
    install_rotation_with(state, oidc, operation, rotated, None)
}
fn install_rotation_with(
    state: &GatewayState,
    oidc: &OidcGateway,
    operation: &RefreshOperation,
    rotated: RotatedAccess<'_>,
    epoch: Option<crate::human_authority::HumanSourcesWriteEpoch>,
) -> ApiResult<SessionBinding> {
    if operation
        .completion_deadline
        .is_some_and(|deadline| oidc.refresh_now(operation.binding.kind) >= deadline)
    {
        drop(epoch);
        fail_refresh(state, oidc, operation, Outcome::Rejected, Reason::Expired)?;
        return Err(credential_invalid());
    }
    let owned_write = state
        .owned_human
        .as_ref()
        .map(|owned| match epoch {
            Some(epoch) => owned.authentication_write_with(epoch),
            None => owned.authentication_write(),
        })
        .transpose()?;
    let RotatedAccess {
        access,
        raw,
        refresh,
        logout,
    } = rotated;
    let principal = PrincipalRefV1::HumanOidc {
        issuer: access.issuer().into(),
        subject: access.subject().into(),
    };
    let validation = (|| {
        if principal != operation.binding.principal
            || access.issuer() != operation.binding.issuer
            || access.client_id() != operation.binding.client_id
            || state.credential_index.lookup(raw).is_some()
            || match owned_write.as_ref() {
                Some(write) => write.credential_collision(&raw_digest(raw)),
                None => human::reject_control_collision(state, raw, None).is_err(),
            }
        {
            return Err(credential_invalid());
        }
        let ceiling = if let Some(write) = owned_write.as_ref() {
            let observation =
                membership_capacity_candidates(state, oidc, &access, &principal, Some(write));
            membership_at(state, oidc, &access, Some((write, &observation.tenant_ids)))?
        } else {
            membership(state, oidc, &access)?
        };
        let expiry = access.expires_at().min(operation.maximum_expiry);
        if expiry <= chrono::Utc::now().timestamp() {
            return Err(credential_invalid());
        }
        let generation = operation
            .binding
            .generation
            .checked_add(1)
            .ok_or_else(credential_invalid)?;
        let access_fingerprint = Fingerprint::access_token(raw);
        let seen = if let Some(write) = owned_write.as_ref() {
            let access_guard = crate::audit::authentication::AuthenticationSourceAccess::write(
                &write.epoch,
                write.source,
            )
            .map_err(audit_failure)?;
            oidc.audit
                .fingerprint_seen_owned(&access_guard, &access_fingerprint)
                .map_err(audit_failure)?
        } else {
            oidc.audit
                .fingerprint_seen(&access_fingerprint)
                .map_err(audit_failure)?
        };
        if seen {
            return Err(conflict());
        }
        let refresh_fingerprint = refresh.map(Fingerprint::refresh_token);
        if refresh_fingerprint.is_some()
            && refresh_fingerprint == operation.binding.refresh_fingerprint
        {
            return Err(credential_invalid());
        }
        Ok((
            ceiling,
            SessionBinding {
                session_id: operation.binding.session_id,
                generation,
                principal: principal.clone(),
                issuer: access.issuer().into(),
                client_id: access.client_id().into(),
                kind: operation.binding.kind,
                access_fingerprint,
                refresh_fingerprint,
                expires_at_unix_seconds: expiry,
            },
        ))
    })();
    let (ceiling, binding) = match validation {
        Ok(value) => value,
        Err(error) => {
            drop(owned_write);
            fail_refresh(
                state,
                oidc,
                operation,
                Outcome::Rejected,
                if error.0 == StatusCode::FORBIDDEN {
                    Reason::NoMembership
                } else {
                    Reason::InvalidResponse
                },
            )?;
            return Err(error);
        }
    };
    let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
    let session = registry
        .sessions
        .get_mut(&binding.session_id.to_string())
        .ok_or_else(conflict)?;
    if session.binding != operation.binding
        || !session.rotating
        || session.pending_refresh.as_ref().is_none_or(|pending| {
            pending.native_close.is_some()
                || pending.record.operation_id != operation.record.operation_id
                || pending.receipt != operation.receipt
        })
    {
        return Err(conflict());
    }
    // Membership/JWKS verification may consume the remaining ticket lifetime.
    // Recheck the retained monotonic deadline at the durable install boundary.
    if operation
        .completion_deadline
        .is_some_and(|deadline| oidc.refresh_now(operation.binding.kind) >= deadline)
        || session
            .pending_refresh
            .as_ref()
            .is_some_and(|pending| oidc.refresh_now(operation.binding.kind) >= pending.deadline)
    {
        drop(registry);
        drop(owned_write);
        fail_refresh(state, oidc, operation, Outcome::Rejected, Reason::Expired)?;
        return Err(credential_invalid());
    }
    let rotation_record = result(
        operation.record.clone(),
        operation.receipt.clone(),
        Outcome::Succeeded,
        Reason::Verified,
        Some(principal.clone()),
    );
    let rotate_res = if let Some(write) = owned_write.as_ref() {
        oidc.audit.rotate_session_owned(
            &write.epoch,
            write.source,
            rotation_record,
            binding.clone(),
            operation.binding.generation,
            operation.binding.access_fingerprint,
        )
    } else {
        oidc.audit.rotate_session(
            rotation_record,
            binding.clone(),
            operation.binding.generation,
            operation.binding.access_fingerprint,
        )
    };
    if let Err(error) = rotate_res {
        if operation.binding.kind != SessionKind::NativeCli {
            registry.sessions.remove(&binding.session_id.to_string());
        }
        return Err(audit_failure(error));
    }
    if let Some(write) = owned_write.as_ref() {
        write.check()?;
    }
    let authorized_data_workspaces = oidc
        .config
        .mapping
        .resolve_authorized_data_workspaces(access.claims())
        .map_err(|_| credential_invalid())?;
    let previous_proof = session.proof.clone();
    session.binding = binding.clone();
    session.access = Arc::new(access);
    session.rotating = false;
    session.pending_refresh = None;
    session.used = Instant::now();
    if logout.is_some() {
        session.logout_context = logout;
    }
    session.proof = OidcHumanProof {
        principal,
        authentication_id: binding.session_id.to_string(),
        generation: binding.generation,
        digest: raw_digest(raw),
        expires_at: binding.expires_at_unix_seconds,
        deadline: (Instant::now()
            + Duration::from_secs(
                binding
                    .expires_at_unix_seconds
                    .saturating_sub(chrono::Utc::now().timestamp())
                    .max(0) as u64,
            ))
        .min(session.created + SESSION_MAX_AGE),
        ceiling,
        mapping_revision: oidc.config.mapping.revision.clone(),
        authorized_data_workspaces,
    };
    drop(registry);
    state.human.retire_oidc_contexts(&previous_proof);
    Ok(binding)
}
pub(super) async fn refresh(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<TokenDelivery>> {
    let oidc = configured(&state)?;
    web(&oidc, request.headers())?;
    let raw = human_bearer(request.headers())
        .ok_or_else(credential_invalid)?
        .to_owned();
    let body: Refresh = json_body(request).await?;
    let begin_epoch = match &state.owned_human {
        Some(owned) => Some(
            owned
                .authentication_write_epoch_for_transition()
                .await
                .map_err(|cause| match cause {
                    human_sources::WriteEpochUnavailable::Busy => human_sources::busy(),
                    human_sources::WriteEpochUnavailable::Unavailable => {
                        human_sources::unavailable()
                    }
                })?,
        ),
        None => None,
    };
    let (operation, refresh_token) = state
        .blocking_identity(move |state| {
            let oidc = configured(&state)?;
            if let Some(owned) = &state.owned_human {
                if owned.credential_collision(&raw_digest(&raw)) {
                    return Err(credential_invalid());
                }
            } else {
                human::reject_control_collision(&state, &raw, None)?;
            }
            if state.credential_index.lookup(&raw).is_some() {
                return Err(credential_invalid());
            }
            if body.version != 1
                || !valid_private_token(
                    &body.refresh_token,
                    oidc.config.provider.limits.max_token_bytes,
                )
            {
                return Err(invalid_request());
            }
            let operation = begin_refresh_with(
                &state,
                &oidc,
                &raw,
                body.authentication_id,
                body.generation,
                SessionKind::WebPkce,
                Some(&body.refresh_token),
                begin_epoch,
            )?;
            Ok((operation.into_async(), body.refresh_token))
        })
        .await?;
    let response = oidc
        .provider
        .refresh(OidcClientKind::Web, &refresh_token, &operation.access)
        .await;
    let complete_epoch = match &state.owned_human {
        Some(owned) => Some(
            owned
                .authentication_write_epoch_for_transition()
                .await
                .map_err(|cause| match cause {
                    human_sources::WriteEpochUnavailable::Busy => human_sources::busy(),
                    human_sources::WriteEpochUnavailable::Unavailable => {
                        human_sources::unavailable()
                    }
                })?,
        ),
        None => None,
    };
    complete_refresh(&state, operation, move |state, operation| {
        let oidc = configured(&state)?;
        match response {
            Ok(login) => {
                let (access, tokens, logout) = login.into_session_parts();
                let binding = install_rotation_with(
                    &state,
                    &oidc,
                    operation,
                    RotatedAccess {
                        access,
                        raw: tokens.access_token(),
                        refresh: tokens.refresh_token(),
                        logout,
                    },
                    complete_epoch,
                )?;
                Ok(Json(delivery(&binding, tokens)?))
            }
            Err(error) => {
                drop(complete_epoch);
                let (outcome, reason) = provider_result(error);
                fail_refresh(&state, &oidc, operation, outcome, reason)?;
                Err(provider_error(error))
            }
        }
    })
    .await
}
fn valid_private_token(raw: &str, max: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max
        && !raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
}
pub(super) async fn rotate(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<Value>> {
    let oidc = configured(&state)?;
    native(request.headers())?;
    let raw = human_bearer(request.headers())
        .ok_or_else(credential_invalid)?
        .to_owned();
    let body: Rotation = json_body(request).await?;
    if body.version != 1
        || !valid_private_token(
            &body.access_token,
            oidc.config.provider.limits.max_token_bytes,
        )
    {
        return Err(invalid_request());
    }
    let next_raw = body.access_token.clone();
    let preparation = Arc::clone(&oidc);
    let operation = state
        .blocking_identity(move |state| {
            let oidc = preparation;
            let cleanup = store_io::CleanupReservation::reserve(&oidc.cleanup_slots)?;
            let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
            let intent = registry.native.get(&body.intent_id).ok_or_else(conflict)?;
            let previous = intent.previous.as_ref().ok_or_else(conflict)?;
            if intent.action != Action::Refresh
                || oidc
                    .refresh_now(previous.kind)
                    .saturating_duration_since(intent.created)
                    >= Duration::from_secs(15)
                || previous.session_id != body.authentication_id
                || previous.generation != body.generation
                || previous.access_fingerprint != Fingerprint::access_token(&raw)
            {
                return Err(credential_invalid());
            }
            let session = registry
                .sessions
                .get(&body.authentication_id.to_string())
                .ok_or_else(credential_invalid)?;
            if session.binding != *previous
                || !session.rotating
                || session.proof.digest != raw_digest(&raw)
                || session.pending_refresh.is_none()
            {
                return Err(credential_invalid());
            }
            if intent.native_close.is_some()
                || session
                    .pending_refresh
                    .as_ref()
                    .is_some_and(|pending| pending.native_close.is_some())
            {
                return Err(conflict());
            }
            let record = native_record(&oidc, intent);
            let binding = previous.clone();
            let access = session.access.clone();
            let maximum_expiry = session.maximum_expiry;
            let created = intent.created;
            let completion_deadline = Some(intent.created + Duration::from_secs(15));
            let receipt = intent.intention.clone().ok_or_else(audit_unavailable)?;
            registry
                .native
                .remove(&body.intent_id)
                .ok_or_else(conflict)?;
            Ok(RefreshOperation {
                record,
                receipt,
                binding,
                access,
                maximum_expiry,
                completion_deadline,
                created,
                owner: Arc::downgrade(&oidc),
                owned_human: state.owned_human.as_ref().map(Arc::downgrade),
                cancel_on_drop: true,
                cleanup: Some(cleanup),
                inline_cleanup: true,
            }
            .into_async())
        })
        .await?;
    let response = oidc.provider.verify_access(&next_raw).await;
    complete_refresh(&state, operation, move |state, operation| {
        let oidc = configured(&state)?;
        let access = match response {
            Ok(access) => access,
            Err(error) => {
                let (outcome, reason) = provider_result(error);
                fail_refresh(&state, &oidc, operation, outcome, reason)?;
                return Err(provider_error(error));
            }
        };
        let binding = install_rotation(
            &state,
            &oidc,
            operation,
            RotatedAccess {
                access,
                raw: &next_raw,
                refresh: None,
                logout: None,
            },
        )?;
        Ok(Json(session_dto(&binding)))
    })
    .await
}
struct LogoutReady {
    session: Session,
    intention: AuthenticationRecordV1,
    receipt: AuthenticationReceiptV1,
}
enum LogoutPreparation {
    Complete(Json<Value>),
    Ready(Box<LogoutReady>),
}
/// Bound of owned closes owed at once in this process, shared equally: one
/// share per plan tenant and one for unattributed closes. A logout, the
/// expiry sweep or the startup reconciliation (every session a previous
/// process left durably Active) can owe more than a share: beyond its own
/// share, a tenant is latched and admits no new owned session for the life of
/// this process; another tenant's backlog never latches it. Closes beyond a
/// share are not retained and stay durably Active until a later startup.
const OWNED_CLOSE_DEBT_CAPACITY: usize = REGISTRY_SESSION_CAPACITY + 256;
/// Closes one owned admission or logout settles at most, and expired sessions
/// one sweep retires at most, so that settlement stays within its caller's
/// budget; what remains waits for the next admission or logout.
pub(super) const SETTLE_LIMIT: usize = 16;
/// Closes the startup reconciliation records at most before serving.
pub(super) const STARTUP_SETTLE_LIMIT: usize = 256;

/// How an owed owned close ends its session in Auth5.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum CloseKind {
    /// The user's logout: `logout`, succeeded, `user_requested`.
    Logout,
    /// An admitted session past its token expiry, absolute age or idle bound:
    /// `expiration`, succeeded, `expired`.
    Expired,
    /// A durably Active session this process never admitted (startup) or
    /// could not register: `expiration`, unknown, `interrupted`.
    Interrupted,
}
impl CloseKind {
    fn action(self) -> Action {
        match self {
            Self::Logout => Action::Logout,
            Self::Expired | Self::Interrupted => Action::Expiration,
        }
    }
    fn result(self) -> (Outcome, Reason) {
        match self {
            Self::Logout => (Outcome::Succeeded, Reason::UserRequested),
            Self::Expired => (Outcome::Succeeded, Reason::Expired),
            Self::Interrupted => (Outcome::Unknown, Reason::Interrupted),
        }
    }
}

/// Why an owned close is still owed. Diagnostics only: no identity.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum CloseDebtReason {
    /// Registered and not yet attempted.
    InFlight,
    /// The exclusive authentication epoch stayed held by other epochs.
    GateBusy,
    /// No epoch could be issued: the owner check failed or no Auth5 source.
    SourceUnavailable,
    /// Auth5 refused or could not record the close.
    AuditUnavailable,
    /// The durable session is neither the exact Active binding nor Closed.
    Unsettled,
}
impl CloseDebtReason {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::InFlight => "in_flight",
            Self::GateBusy => "write_gate_busy",
            Self::SourceUnavailable => "source_unavailable",
            Self::AuditUnavailable => "audit_unavailable",
            Self::Unsettled => "durable_state_unsettled",
        }
    }
}
impl From<human_sources::WriteEpochUnavailable> for CloseDebtReason {
    fn from(cause: human_sources::WriteEpochUnavailable) -> Self {
        match cause {
            human_sources::WriteEpochUnavailable::Busy => Self::GateBusy,
            human_sources::WriteEpochUnavailable::Unavailable => Self::SourceUnavailable,
        }
    }
}

/// One owned close still owed to Auth5. Access was already removed, or never
/// opened in this process. The exact intention keeps one stable operation id,
/// so a settlement appends that intention and its close at most once.
pub(super) struct OwnedCloseDebt {
    binding: SessionBinding,
    intention: AuthenticationRecordV1,
    kind: CloseKind,
    /// The tenant part Auth5 charged with the session. Only admissions whose
    /// memberships include it wait. `None` (unattributed) holds back no
    /// admission: it is reported, and settled by logouts and startup.
    owner: Option<RegistryTenantKey>,
    since: Instant,
    reason: CloseDebtReason,
}
impl OwnedCloseDebt {
    pub(super) fn new(
        oidc: &OidcGateway,
        binding: SessionBinding,
        kind: CloseKind,
        owner: Option<RegistryTenantKey>,
    ) -> Self {
        let intention = record(
            oidc,
            kind.action(),
            binding.session_id,
            &binding.client_id,
            Some(binding.principal.clone()),
            None,
            Uuid::new_v4(),
        );
        Self {
            binding,
            intention,
            kind,
            owner,
            since: Instant::now(),
            reason: CloseDebtReason::InFlight,
        }
    }
}

/// Which owed closes, and which expired sessions, one settlement may handle.
pub(super) enum SettleScope<'a> {
    /// Every one: a logout, or the startup reconciliation.
    Every,
    /// An admission: only those charged to these verified membership tenants.
    /// Another tenant's debt, or an unattributed one, is not its work.
    Tenants(&'a [String]),
}

/// The registry keys a scope covers; `None` covers every tenant and the
/// unattributed closes.
fn scope_keys(registry: &Registry, scope: &SettleScope<'_>) -> Option<Vec<RegistryTenantKey>> {
    match scope {
        SettleScope::Every => None,
        SettleScope::Tenants(tenants) => Some(
            registry
                .tenant_limits
                .as_ref()
                .and_then(|limits| limits.verified_memberships(tenants).ok())
                .map(|scope| scope.keys().collect())
                .unwrap_or_default(),
        ),
    }
}

/// Whether `owner` belongs to the scope these keys describe.
fn in_scope(keys: Option<&[RegistryTenantKey]>, owner: Option<RegistryTenantKey>) -> bool {
    match keys {
        None => true,
        Some(keys) => owner.is_some_and(|owner| keys.contains(&owner)),
    }
}

/// The registry key of one tenant of the verified plan, if it has one.
fn tenant_key(registry: &Registry, tenant: &str) -> Option<RegistryTenantKey> {
    registry
        .tenant_limits
        .as_ref()?
        .verified_memberships(&[tenant.to_owned()])
        .ok()?
        .keys()
        .next()
}

/// The tenant part Auth5 charged with a just admitted session, read back under
/// the admission's own epoch, with one retry. If both reads fail, a session
/// whose verified memberships name exactly one tenant was charged to it;
/// otherwise the session stays unattributed (`None`), which holds back no
/// tenant and is reported.
fn charged_tenant(
    oidc: &OidcGateway,
    registry: &Registry,
    write: &OwnedAuthenticationWrite<'_>,
    session_id: Uuid,
    memberships: Option<&VerifiedRegistryTenants>,
) -> Option<RegistryTenantKey> {
    for _ in 0..2 {
        #[cfg(test)]
        if oidc
            .charged_tenant_read_fault
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            continue;
        }
        let read = crate::audit::authentication::AuthenticationSourceAccess::write(
            &write.epoch,
            write.source,
        )
        .and_then(|access| oidc.audit.session_tenant_owned(&access, session_id));
        if let Ok(tenant) = read {
            return tenant.and_then(|tenant| tenant_key(registry, &tenant));
        }
    }
    let mut keys = memberships?.keys();
    match (keys.next(), keys.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

/// Record one owned close: the intention, then the close of that exact
/// binding. Re-appending the same intention returns its committed receipt and
/// the derived close record is identical, so a retry never duplicates either.
fn record_owned_close(
    oidc: &OidcGateway,
    write: &OwnedAuthenticationWrite<'_>,
    binding: &SessionBinding,
    intention: &AuthenticationRecordV1,
    kind: CloseKind,
) -> ApiResult<()> {
    let receipt = oidc
        .audit
        .append_typed_owned(&write.epoch, write.source, intention.clone())
        .map_err(audit_failure)?;
    let (outcome, reason) = kind.result();
    oidc.audit
        .close_session_owned(
            &write.epoch,
            write.source,
            result(
                intention.clone(),
                receipt,
                outcome,
                reason,
                Some(binding.principal.clone()),
            ),
            binding.generation,
            binding.access_fingerprint,
        )
        .map_err(audit_failure)?;
    Ok(())
}

/// Owed closes one tenant, or the unattributed ones, may hold at once: an
/// equal share of the bound, one per plan tenant and one for unattributed.
fn owed_close_share(registry: &Registry) -> usize {
    let tenants = registry
        .tenant_limits
        .as_ref()
        .map_or(0, |limits| limits.count());
    (OWNED_CLOSE_DEBT_CAPACITY / (tenants + 1)).max(1)
}

/// Register a close as owed in the registry section that removed its session,
/// before any durable attempt: an admission that takes the registry later
/// already sees it. A session owes at most one close. Beyond its owner's
/// share, the close is not retained: a charged tenant is latched, never
/// another; an unattributed close is counted as dropped.
pub(super) fn owe_owned_close(registry: &mut Registry, debt: OwnedCloseDebt) {
    if registry.owned_close_debt.iter().any(|owed| {
        owed.intention.operation_id == debt.intention.operation_id
            || owed.binding.session_id == debt.binding.session_id
    }) {
        return;
    }
    let held = registry
        .owned_close_debt
        .iter()
        .filter(|owed| owed.owner == debt.owner)
        .count();
    if held < owed_close_share(registry) {
        registry.owned_close_debt.push(debt);
        return;
    }
    match debt.owner {
        Some(tenant) => {
            if !registry.owned_close_latched.contains(&tenant) {
                registry.owned_close_latched.push(tenant);
            }
        }
        None => {
            registry.owned_close_unattributed_dropped =
                registry.owned_close_unattributed_dropped.saturating_add(1);
        }
    }
}

/// Whether an owned admission for these registry tenants must wait: a close
/// charged to a tenant it is a member of, or that tenant's latch. Without
/// verified tenants, any charged close or latch holds it. Unattributed closes
/// hold back no admission.
fn owes_owned_close(registry: &Registry, tenants: Option<&VerifiedRegistryTenants>) -> bool {
    let owes = |key: RegistryTenantKey| {
        registry.owned_close_latched.contains(&key)
            || registry
                .owned_close_debt
                .iter()
                .any(|owed| owed.owner == Some(key))
    };
    match tenants {
        Some(tenants) => tenants.keys().any(owes),
        None => {
            !registry.owned_close_latched.is_empty()
                || registry
                    .owned_close_debt
                    .iter()
                    .any(|owed| owed.owner.is_some())
        }
    }
}

/// The startup reconciliation's debt: each session a previous process left
/// durably Active is owed an Interrupted close, keyed by its charged tenant.
pub(super) fn owe_startup_closes(
    oidc: &OidcGateway,
    sessions: Vec<(SessionBinding, Option<String>)>,
) {
    let mut registry = oidc
        .registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (binding, tenant) in sessions {
        let owner = tenant.and_then(|tenant| tenant_key(&registry, &tenant));
        let debt = OwnedCloseDebt::new(oidc, binding, CloseKind::Interrupted, owner);
        owe_owned_close(&mut registry, debt);
    }
}

fn mark_owned_close(oidc: &OidcGateway, operation_id: Uuid, reason: CloseDebtReason) {
    let mut registry = oidc
        .registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    registry.owned_close_last_failure = Some(reason);
    let mut affected_tenants = Vec::new();
    for owed in registry
        .owned_close_debt
        .iter_mut()
        .filter(|owed| owed.intention.operation_id == operation_id)
    {
        owed.reason = reason;
        if let Some(owner) = owed.owner {
            affected_tenants.push(owner);
        }
    }
    for owner in affected_tenants {
        registry
            .owned_close_last_failure_by_tenant
            .insert(owner, reason);
    }
}

/// Every owed close not yet attempted could not be: name the cause.
pub(super) fn mark_owed_closes(oidc: &OidcGateway, reason: CloseDebtReason) {
    let mut registry = oidc
        .registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if registry.owned_close_debt.is_empty() {
        return;
    }
    registry.owned_close_last_failure = Some(reason);
    let mut affected_tenants = Vec::new();
    for owed in registry
        .owned_close_debt
        .iter_mut()
        .filter(|owed| owed.reason == CloseDebtReason::InFlight)
    {
        owed.reason = reason;
        if let Some(owner) = owed.owner {
            affected_tenants.push(owner);
        }
    }
    for owner in affected_tenants {
        registry
            .owned_close_last_failure_by_tenant
            .insert(owner, reason);
    }
}

fn retire_owned_close(oidc: &OidcGateway, operation_id: Uuid) {
    oidc.registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .owned_close_debt
        .retain(|owed| owed.intention.operation_id != operation_id);
}

/// Settle one owed close from its durable current state: the exact Active
/// binding is closed with the stable intention, a Closed session needs
/// nothing, and any other state keeps the debt (`Ok(false)`).
fn settle_owned_close(
    oidc: &OidcGateway,
    write: &OwnedAuthenticationWrite<'_>,
    binding: &SessionBinding,
    intention: &AuthenticationRecordV1,
    kind: CloseKind,
) -> ApiResult<bool> {
    let access =
        crate::audit::authentication::AuthenticationSourceAccess::write(&write.epoch, write.source)
            .map_err(audit_failure)?;
    let current = oidc
        .audit
        .session_current_owned(&access, binding.session_id)
        .map_err(audit_failure)?;
    match current {
        Some(current) if matches!(current.state, SessionState::Closed { .. }) => Ok(true),
        Some(current) if current.state == SessionState::Active && current.binding == *binding => {
            record_owned_close(oidc, write, binding, intention, kind)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Best-effort settlement of at most `limit` owed closes in `scope`, oldest
/// first, under the caller's write epoch. Each close stands alone: one that
/// cannot be recorded stays owed by its own tenant and does not hold back the
/// others.
pub(super) fn settle_owned_close_debt(
    oidc: &OidcGateway,
    write: &OwnedAuthenticationWrite<'_>,
    scope: SettleScope<'_>,
    limit: usize,
) {
    let owed: Vec<_> = {
        let registry = oidc
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let keys = scope_keys(&registry, &scope);
        registry
            .owned_close_debt
            .iter()
            .filter(|owed| in_scope(keys.as_deref(), owed.owner))
            .take(limit)
            .map(|owed| (owed.binding.clone(), owed.intention.clone(), owed.kind))
            .collect()
    };
    for (binding, intention, kind) in owed {
        if write.check().is_err() {
            return;
        }
        match settle_owned_close(oidc, write, &binding, &intention, kind) {
            Ok(true) => retire_owned_close(oidc, intention.operation_id),
            Ok(false) => mark_owned_close(oidc, intention.operation_id, CloseDebtReason::Unsettled),
            Err(_) => mark_owned_close(
                oidc,
                intention.operation_id,
                CloseDebtReason::AuditUnavailable,
            ),
        }
    }
}

/// Retire at most `SETTLE_LIMIT` admitted owned sessions in `scope`, web or
/// native alike, that are no longer fresh (token expiry, absolute age or idle
/// bound): their access and contexts end and each one is owed its Expired
/// close, which the caller then settles. An admission sweeps only the
/// sessions charged to its own tenants. There is no other owned reap: expiry
/// is made durable lazily, by the next owned admission of the tenant, the
/// next logout, or a startup. Memory only.
fn sweep_expired_owned(state: &GatewayState, oidc: &OidcGateway, scope: &SettleScope<'_>) {
    let retired: Vec<OidcHumanProof> = {
        let mut registry = oidc
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let keys = scope_keys(&registry, scope);
        let expired: Vec<String> = registry
            .sessions
            .iter()
            .filter(|(_, session)| {
                !session.rotating
                    && session.pending_refresh.is_none()
                    && !session_fresh(session)
                    && in_scope(keys.as_deref(), session.capacity_tenant)
            })
            .map(|(id, _)| id.clone())
            .take(SETTLE_LIMIT)
            .collect();
        let mut retired = Vec::with_capacity(expired.len());
        for id in expired {
            let Some(session) = registry.sessions.remove(&id) else {
                continue;
            };
            let session_id = session.binding.session_id;
            registry
                .native
                .retain(|_, intent| intent.session_id != session_id);
            let debt = OwnedCloseDebt::new(
                oidc,
                session.binding,
                CloseKind::Expired,
                session.capacity_tenant,
            );
            owe_owned_close(&mut registry, debt);
            retired.push(session.proof);
        }
        retired
    };
    for proof in &retired {
        state.human.retire_oidc_contexts(proof);
    }
}

/// Process-wide close-debt presence summary for unit tests only; never exposed
/// anonymously on `/auth/oidc/cli-profile`.
#[cfg(test)]
pub(super) fn owned_close_debt_presence(
    registry: &Registry,
) -> crate::oidc::OwnedCloseDebtPresenceV1 {
    crate::oidc::OwnedCloseDebtPresenceV1 {
        owed: !registry.owned_close_debt.is_empty()
            || registry.owned_close_unattributed_dropped > 0,
        latched: !registry.owned_close_latched.is_empty(),
    }
}

/// The detailed diagnostic of the owed closes of this process, for platform
/// diagnostics and tests: counts, the oldest age and the last reason;
/// never a session or a person.
#[cfg(test)]
pub(super) fn owned_close_debt_status(registry: &Registry) -> OwnedCloseDebtStatus {
    OwnedCloseDebtStatus {
        count: registry.owned_close_debt.len(),
        unattributed: registry
            .owned_close_debt
            .iter()
            .filter(|owed| owed.owner.is_none())
            .count(),
        unattributed_dropped: registry.owned_close_unattributed_dropped,
        oldest_age_seconds: registry
            .owned_close_debt
            .iter()
            .map(|owed| owed.since.elapsed().as_secs())
            .max(),
        last_failure: registry
            .owned_close_last_failure
            .map(CloseDebtReason::as_str),
        latched: !registry.owned_close_latched.is_empty(),
    }
}

/// Tenant-scoped diagnostic for a tenant administrator: includes only closes
/// attributed to `tenant_id`, never another tenant's debt or platform-wide
/// unattributed counters.
pub(super) fn owned_close_debt_status_for_tenant(
    registry: &Registry,
    tenant_id: &str,
) -> OwnedCloseDebtStatus {
    let Some(key) = tenant_key(registry, tenant_id) else {
        return OwnedCloseDebtStatus {
            count: 0,
            unattributed: 0,
            unattributed_dropped: 0,
            oldest_age_seconds: None,
            last_failure: None,
            latched: false,
        };
    };
    let count = registry
        .owned_close_debt
        .iter()
        .filter(|owed| owed.owner == Some(key))
        .count();
    let oldest_age_seconds = registry
        .owned_close_debt
        .iter()
        .filter(|owed| owed.owner == Some(key))
        .map(|owed| owed.since.elapsed().as_secs())
        .max();
    let latched = registry.owned_close_latched.contains(&key);
    let last_failure = registry
        .owned_close_last_failure_by_tenant
        .get(&key)
        .map(|reason| reason.as_str());
    OwnedCloseDebtStatus {
        count,
        unattributed: 0,
        unattributed_dropped: 0,
        oldest_age_seconds,
        last_failure,
        latched,
    }
}

/// See `owned_close_debt_status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OwnedCloseDebtStatus {
    pub count: usize,
    pub unattributed: usize,
    pub unattributed_dropped: u64,
    pub oldest_age_seconds: Option<u64>,
    pub last_failure: Option<&'static str>,
    pub latched: bool,
}

fn owned_logout_candidate(oidc: &OidcGateway, body: &Logout, raw: Option<&str>) -> bool {
    let Some(raw) = raw else {
        return false;
    };
    oidc.registry.lock().is_ok_and(|registry| {
        registry
            .sessions
            .get(&body.authentication_id.to_string())
            .is_some_and(|session| {
                session.binding.generation == body.generation
                    && session.proof.digest == raw_digest(raw)
            })
    })
}

pub(super) enum OwnedLogoutOutcome {
    Unknown,
    Closed {
        audit: &'static str,
        kind: SessionKind,
        logout_context: Option<OidcLogoutContext>,
    },
}

#[cfg(test)]
impl OwnedLogoutOutcome {
    pub(super) fn into_json_without_provider(self) -> Json<Value> {
        match self {
            Self::Unknown => Json(
                json!({"version":1,"local_session":"unknown","provider_logout":"not_attempted","audit":"unavailable"}),
            ),
            Self::Closed { audit, .. } => Json(
                json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":audit}),
            ),
        }
    }
}

fn owned_native_logout(
    state: &GatewayState,
    owned: &human_sources::OwnedHumanGateway,
    oidc: &OidcGateway,
    headers: &HeaderMap,
    body: Logout,
    raw: Option<&str>,
    epoch: Option<
        Result<
            crate::human_authority::HumanSourcesWriteEpoch,
            human_sources::WriteEpochUnavailable,
        >,
    >,
) -> ApiResult<OwnedLogoutOutcome> {
    let key = body.authentication_id.to_string();
    let (session, intention) = {
        let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
        let Some(current) = registry.sessions.get(&key).filter(|session| {
            session.binding.generation == body.generation
                && raw.is_some_and(|raw| {
                    session.proof.digest == raw_digest(raw)
                        && session.binding.access_fingerprint == Fingerprint::access_token(raw)
                })
        }) else {
            return Ok(OwnedLogoutOutcome::Unknown);
        };
        if current.binding.kind == SessionKind::WebPkce {
            web(oidc, headers)?;
        } else {
            native(headers)?;
        }
        if current.rotating {
            return Err(conflict());
        }
        let session = registry.sessions.remove(&key).ok_or_else(conflict)?;
        registry
            .native
            .retain(|_, intent| intent.session_id != body.authentication_id);
        // One stable intention: a later settlement re-appends exactly this record.
        let debt = OwnedCloseDebt::new(
            oidc,
            session.binding.clone(),
            CloseKind::Logout,
            session.capacity_tenant,
        );
        let intention = debt.intention.clone();
        owe_owned_close(&mut registry, debt);
        (session, intention)
    };
    state.human.retire_oidc_contexts(&session.proof);
    // The real cause of a missing epoch: a gate still held after the bounded
    // wait, or no epoch at all. A logout that did not wait tries once.
    let write = match epoch {
        Some(Ok(epoch)) => owned
            .authentication_write_with(epoch)
            .map_err(|_| CloseDebtReason::SourceUnavailable),
        Some(Err(cause)) => Err(cause.into()),
        None => owned
            .try_authentication_write()
            .map_err(CloseDebtReason::from),
    };
    // This close first, then expired sessions and other owed closes, bounded.
    let attempt = write.and_then(|write| {
        let settled = settle_owned_close(
            oidc,
            &write,
            &session.binding,
            &intention,
            CloseKind::Logout,
        )
        .map_err(|_| CloseDebtReason::AuditUnavailable)?;
        // After the close, a failed epoch check is the owner's or coverage's,
        // not Auth5's.
        write
            .check()
            .map_err(|_| CloseDebtReason::SourceUnavailable)?;
        Ok(settled.then_some(write))
    });
    let audit = match attempt {
        Ok(Some(write)) => {
            retire_owned_close(oidc, intention.operation_id);
            sweep_expired_owned(state, oidc, &SettleScope::Every);
            settle_owned_close_debt(oidc, &write, SettleScope::Every, SETTLE_LIMIT);
            "recorded"
        }
        Ok(None) => {
            mark_owned_close(oidc, intention.operation_id, CloseDebtReason::Unsettled);
            "unavailable"
        }
        Err(reason) => {
            mark_owned_close(oidc, intention.operation_id, reason);
            "unavailable"
        }
    };
    Ok(OwnedLogoutOutcome::Closed {
        audit,
        kind: session.binding.kind,
        logout_context: session.logout_context,
    })
}

pub(super) async fn logout(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<Value>> {
    let oidc = configured(&state)?;
    let headers = request.headers().clone();
    let raw = human_bearer(&headers).map(str::to_owned);
    let body: Logout = json_body(request).await?;
    if body.version != 1 || body.generation == 0 {
        return Err(invalid_request());
    }
    if let Some(owned) = state.owned_human.as_ref() {
        // Wait, bounded and fair, for the exclusive authentication epoch so
        // that ordinary concurrent reads do not turn this close into a debt.
        // Only a bearer matching a registered session of this exact
        // generation may wait; anything else answers without the epoch.
        let epoch = if owned_logout_candidate(&oidc, &body, raw.as_deref()) {
            Some(owned.authentication_write_epoch().await)
        } else {
            None
        };
        let outcome = state
            .blocking_identity(move |state| {
                let owned = state
                    .owned_human
                    .as_ref()
                    .ok_or_else(human_sources::unavailable)?;
                let oidc = configured(&state)?;
                owned_native_logout(&state, owned, &oidc, &headers, body, raw.as_deref(), epoch)
            })
            .await?;
        return match outcome {
            OwnedLogoutOutcome::Unknown => Ok(Json(
                json!({"version":1,"local_session":"unknown","provider_logout":"not_attempted","audit":"unavailable"}),
            )),
            OwnedLogoutOutcome::Closed {
                audit,
                kind,
                logout_context,
            } => {
                // Local session closure and durable audit are already settled.
                // For a Web PKCE session, invoke the configured provider
                // end-session endpoint with its retained logout context; the
                // native CLI performs its own provider logout directly.
                let provider = if kind == SessionKind::NativeCli {
                    "not_attempted"
                } else if let Some(context) = logout_context {
                    match oidc.provider.logout_idp(context).await {
                        Ok(()) => "accepted",
                        Err(OidcError::NotConfigured) => "unsupported",
                        Err(OidcError::TransportUnavailable) => "unavailable",
                        Err(_) => "failed",
                    }
                } else {
                    "unsupported"
                };
                Ok(Json(
                    json!({"version":1,"local_session":"closed","provider_logout":provider,"audit":audit}),
                ))
            }
        };
    }
    let prepared = state.blocking_identity(move |state| {
    let oidc = configured(&state)?;
    let session = {
        let mut registry = oidc.registry.lock().map_err(|_| audit_unavailable())?;
        let session = registry.sessions.get(&body.authentication_id.to_string());
        let Some(session) = session.filter(|session| {
            session.binding.generation == body.generation
                && raw.as_ref().is_some_and(|raw| {
                    session.proof.digest == raw_digest(raw)
                        && session.binding.access_fingerprint == Fingerprint::access_token(raw)
                })
        }) else {
            return Ok(LogoutPreparation::Complete(Json(
                json!({"version":1,"local_session":"unknown","provider_logout":"not_attempted","audit":"unavailable"}),
            )));
        };
        if session.binding.kind == SessionKind::WebPkce {
            web(&oidc, &headers)?;
        } else {
            native(&headers)?;
        }
        if session.binding.kind == SessionKind::NativeCli
            && (session.rotating || session.pending_refresh.is_some()) {
            let binding = session.binding.clone();
            let response = match request_native_logout(&oidc, &mut registry, &binding)? {
                NativeLogoutDisposition::Recorded => json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"recorded"}),
                NativeLogoutDisposition::AlreadyClosed => json!({"version":1,"local_session":"unknown","provider_logout":"not_attempted","audit":"unavailable"}),
            };
            return Ok(LogoutPreparation::Complete(Json(response)));
        }
        let session = registry
            .sessions
            .remove(&body.authentication_id.to_string())
            .ok_or_else(conflict)?;
        registry
            .native
            .retain(|_, intent| intent.session_id != body.authentication_id);
        session
    };
    let intention = record(
        &oidc,
        Action::Logout,
        session.binding.session_id,
        &session.binding.client_id,
        Some(session.binding.principal.clone()),
        None,
        Uuid::new_v4(),
    );
    let receipt = match oidc.audit.append_typed(intention.clone()) {
        Ok(receipt) => receipt,
        Err(_) => {
            return Ok(LogoutPreparation::Complete(Json(
                json!({"version":1,"local_session":"closed","provider_logout":"not_attempted","audit":"unavailable"}),
            )));
        }
    };
    Ok(LogoutPreparation::Ready(Box::new(LogoutReady {session, intention, receipt})))
    }).await?;
    let mut prepared = match prepared {
        LogoutPreparation::Complete(response) => return Ok(response),
        LogoutPreparation::Ready(prepared) => prepared,
    };
    let session = &mut prepared.session;
    let provider = if session.binding.kind == SessionKind::NativeCli {
        "not_attempted"
    } else if let Some(context) = session.logout_context.take() {
        match oidc.provider.logout_idp(context).await {
            Ok(()) => "accepted",
            Err(OidcError::NotConfigured) => "unsupported",
            Err(OidcError::TransportUnavailable) => "unavailable",
            Err(_) => "failed",
        }
    } else {
        "unsupported"
    };
    state.blocking_identity(move |state| {
    let oidc = configured(&state)?;
    let LogoutReady { session, intention, receipt } = *prepared;
    let audited = oidc
        .audit
        .close_session(
            result(
                intention,
                receipt,
                Outcome::Succeeded,
                Reason::UserRequested,
                Some(session.binding.principal.clone()),
            ),
            session.binding.generation,
            session.binding.access_fingerprint,
        )
        .is_ok();
    Ok(Json(
        json!({"version":1,"local_session":"closed","provider_logout":provider,"audit":if audited {"recorded"}else{"unavailable"}}),
    ))
    }).await
}
