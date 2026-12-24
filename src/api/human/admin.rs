//! Administration reads of the 360° views: quota, usage, memberships and the
//! effective configuration kinds. Each route selects one offered context,
//! lets the Store revalidate it and record the read before any result, then
//! re-reads credential, membership and authorization before publication. On
//! the owned source profile, these reads run in the proof's own retained source.
use super::*;
use crate::audit::{HumanMembershipFrameV1, HumanUsageFrameV1};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeysetQuery {
    limit: Option<usize>,
    cursor: Option<String>,
}
/// Authenticated cursor selection: the route and the page size. The route
/// name keeps a cursor of one traversal from opening another.
#[derive(Serialize)]
struct KeysetKey {
    #[serde(skip_serializing_if = "Option::is_none")]
    q: Option<RegistrySearch>,
    route: &'static str,
    limit: usize,
}

fn publish_check(
    state: &GatewayState,
    proof: &VerifiedHuman,
    headers: &HeaderMap,
    id: &str,
    version: &str,
) -> ApiResult<()> {
    reauthenticate(state, proof)?;
    let (current, _, _) = selected_context(state, proof, headers)?;
    if current.id != id || current.authorization_version != version {
        return Err(context_failure("context_revoked"));
    }
    Ok(())
}
fn unredacted<T: Serialize>(proof: &VerifiedHuman, body: &T) -> ApiResult<()> {
    let value = serde_json::to_value(body).map_err(|_| invalid_request())?;
    if proof.redactor.value(&value) != value {
        return Err(store_failure(anyhow::anyhow!(
            "administration read requires redaction"
        )));
    }
    Ok(())
}
fn page_limit(limit: Option<usize>) -> ApiResult<usize> {
    let limit = limit.unwrap_or(50);
    if !(1..=HUMAN_MAX_PAGE_ITEMS).contains(&limit) {
        return Err(invalid_request());
    }
    Ok(limit)
}

pub(super) async fn integrity(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<crate::audit::retention::OwnedAuditIntegrity>> {
    if request_uri.query().is_some() {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let body = if let Some(owned) = &state.owned_human {
            let source = owned_context_source(&state, &proof, &tenant)?;
            owned.audit_integrity_tenant(source, &tenant.store, &scope, &proof.redactor)?
        } else {
            return Err(super::super::human_sources::unavailable());
        };
        publish_check(
            &state,
            &proof,
            &headers,
            &context.id,
            &context.authorization_version,
        )?;
        unredacted(&proof, &body)?;
        Ok(Json(body))
    })
    .await
}

pub(super) async fn quota(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanQuotaV1>> {
    if request_uri.query().is_some() {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let frame = HumanUsageFrameV1::new(&context.id, &context.authorization_version)
            .map_err(store_failure)?;
        let body = if let Some(owned) = &state.owned_human {
            let source = owned_context_source(&state, &proof, &tenant)?;
            owned.quota_tenant(
                source,
                &tenant.store,
                &scope,
                &frame,
                &tenant.worker_quota,
                &proof.redactor,
            )?
        } else {
            let store = tenant.store.sqlite_api()?;
            store
                .human_quota(&scope, &frame, &tenant.worker_quota, &proof.redactor)
                .map_err(store_failure)?
        };
        publish_check(
            &state,
            &proof,
            &headers,
            &context.id,
            &context.authorization_version,
        )?;
        unredacted(&proof, &body)?;
        Ok(Json(body))
    })
    .await
}

pub(super) async fn usage(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<KeysetQuery>, QueryRejection>,
) -> ApiResult<Json<HumanUsagePageV1>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let limit = page_limit(query.limit)?;
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let key = KeysetKey {
            route: "human_usage_v1",
            q: None,
            limit,
        };
        let mut cursor = context
            .start_workers(&key, query.cursor.as_deref())
            .map_err(state_failure)?;
        let frame = HumanUsageFrameV1::new(&context.id, &context.authorization_version)
            .map_err(store_failure)?;
        let after = cursor.after_worker_id.as_deref();
        let store = tenant.store.sqlite_api()?;
        let page = if let Some(owned) = &state.owned_human {
            let source = owned_context_source(&state, &proof, &tenant)?;
            owned.usage(source, store, &scope, &frame, after, limit, &proof.redactor)?
        } else {
            store
                .human_usage(&scope, &frame, after, limit, &proof.redactor)
                .map_err(store_failure)?
        };
        publish_check(
            &state,
            &proof,
            &headers,
            &context.id,
            &context.authorization_version,
        )?;
        cursor.after_worker_id = page.after_attempt_id;
        let mut body = page.page;
        unredacted(&proof, &body)?;
        let bytes = serde_json::to_vec(&body)
            .map_err(|_| invalid_request())?
            .len();
        cursor = context
            .advance_workers(cursor, bytes)
            .map_err(state_failure)?;
        body.next_cursor = if body.has_more {
            Some(context.seal_workers(&key, &cursor).map_err(state_failure)?)
        } else {
            None
        };
        Ok(Json(body))
    })
    .await
}

pub(super) async fn memberships(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<RegistryQuery>, QueryRejection>,
) -> ApiResult<Json<HumanMembershipPageV1>> {
    let Query(query) = query.map_err(|_| invalid_request())?;
    let limit = page_limit(query.limit)?;
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let key = KeysetKey {
            route: "human_memberships_v1",
            q: query.q,
            limit,
        };
        let mut cursor = context
            .start_workers(&key, query.cursor.as_deref())
            .map_err(state_failure)?;
        let frame = HumanMembershipFrameV1::new(&context.id, &context.authorization_version)
            .map_err(store_failure)?;
        let after = cursor.after_worker_id.clone();
        let store = tenant.store.sqlite_api()?;
        let page = if let Some(owned) = &state.owned_human {
            let source = owned_context_source(&state, &proof, &tenant)?;
            owned.memberships(
                source,
                store,
                &scope,
                &frame,
                after.as_deref(),
                RegistryWindow {
                    limit,
                    search: key.q.as_ref(),
                },
                &proof.redactor,
            )?
        } else {
            if key.q.is_some() {
                return Err(invalid_request());
            }
            store
                .human_memberships(&scope, &frame, after.as_deref(), limit, &proof.redactor)
                .map_err(store_failure)?
        };
        publish_check(
            &state,
            &proof,
            &headers,
            &context.id,
            &context.authorization_version,
        )?;
        cursor.after_worker_id = page.after_membership_id;
        let mut body = page.page;
        body.require_unredacted_metadata(&proof.redactor)
            .map_err(store_failure)?;
        let bytes = serde_json::to_vec(&body)
            .map_err(|_| invalid_request())?
            .len();
        cursor = context
            .advance_workers(cursor, bytes)
            .map_err(state_failure)?;
        body.next_cursor = if body.has_more {
            Some(context.seal_workers(&key, &cursor).map_err(state_failure)?)
        } else {
            None
        };
        Ok(Json(body))
    })
    .await
}

pub(super) async fn configuration(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request_uri: axum::http::Uri,
) -> ApiResult<Json<HumanConfigurationV1>> {
    if request_uri.query().is_some() {
        return Err(invalid_request());
    }
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        let facts = if let Some(owned) = &state.owned_human {
            let source = owned_context_source(&state, &proof, &tenant)?;
            owned.configuration_facts_tenant(source, &tenant.store, &scope, &proof.redactor)?
        } else {
            let store = tenant.store.sqlite_api()?;
            store
                .human_configuration_facts(&scope, &proof.redactor)
                .map_err(store_failure)?
        };
        publish_check(
            &state,
            &proof,
            &headers,
            &context.id,
            &context.authorization_version,
        )?;
        use ConfigurationAxisV1 as A;
        use ConfigurationProvenanceV1 as P;
        let entry = |axis, key: &str, value: &str, provenance| ConfigurationEntryV1 {
            axis,
            key: key.into(),
            value: value.into(),
            provenance,
        };
        let (engine, selection) = match &state.jev {
            Some(backend) => {
                let (engine, source) = backend.describe();
                (engine, source)
            }
            None => ("rust_policy_only", "default"),
        };
        let oidc = state.oidc.as_ref();
        let mut entries = vec![
            entry(
                A::Build,
                "product_version",
                env!("CARGO_PKG_VERSION"),
                P::Configured,
            ),
            entry(
                A::Topology,
                "source_profile",
                if state.owned_human.is_some() {
                    "owned_sources"
                } else {
                    "legacy"
                },
                P::Configured,
            ),
            entry(A::Identity, "local_credentials", "enabled", P::Default),
            entry(
                A::Identity,
                "oidc",
                match (&state.owned_human, oidc) {
                    (Some(_), Some(_)) => "native_intent_only",
                    (Some(owned), None) if owned.oidc_selected() => "selected_unavailable",
                    (_, Some(_)) => "enabled",
                    (_, None) => "disabled",
                },
                P::Configured,
            ),
            entry(
                A::Identity,
                "oidc_transport",
                oidc.map(|gateway| gateway.transport_kind())
                    .unwrap_or("none"),
                if oidc.is_some() {
                    P::Configured
                } else {
                    P::Default
                },
            ),
            entry(
                A::Storage,
                "backend",
                tenant.store.backend_name(),
                P::Configured,
            ),
            entry(
                A::Storage,
                "tls_profile",
                if tenant.store.backend_name() == "mysql" {
                    "tls_required"
                } else {
                    "not_applicable"
                },
                P::Derived,
            ),
            entry(
                A::Storage,
                "store_format",
                &facts.store_format.to_string(),
                P::Derived,
            ),
            entry(
                A::Storage,
                "human_rights_marker",
                if facts.human_rights_marker {
                    "installed"
                } else {
                    "absent"
                },
                P::Derived,
            ),
            entry(A::Decision, "engine", engine, P::Configured),
            entry(A::Decision, "selection", selection, P::Configured),
            entry(
                A::Runtime,
                "declared_runtime_kinds",
                &if facts.declared_runtime_kinds.is_empty() {
                    "none".to_owned()
                } else {
                    facts.declared_runtime_kinds.join(",")
                },
                P::Declared,
            ),
            entry(
                A::Runtime,
                "kubernetes_held_create",
                if tenant.held_create_policy.is_some() {
                    "configured"
                } else {
                    "not_configured"
                },
                P::Configured,
            ),
            entry(
                A::Egress,
                "mode",
                if state
                    .aifm
                    .as_ref()
                    .is_some_and(|svc| svc.web_egress_mediator_configured())
                {
                    "mediated_web_and_default_deny"
                } else {
                    "default_deny"
                },
                P::Derived,
            ),
            entry(
                A::Providers,
                "availability",
                if state.ai_assistant.is_some() || state.jev.is_some() {
                    "configured"
                } else {
                    "deterministic_only"
                },
                P::Derived,
            ),
        ];
        // The owned OIDC close debt of this gateway process: counts, an age
        // and a reason, never a session or a person. The anonymous CLI
        // profile only says whether a close is owed and whether a tenant is
        // latched.
        let close_debt_keys = super::super::oidc::OWNED_CLOSE_DEBT_KEYS;
        match (&state.owned_human, oidc) {
            (Some(_), Some(oidc)) => {
                match oidc.owned_close_debt_entries_for_tenant(&tenant.tenant_id) {
                    Some(words) => entries.extend(
                        words
                            .iter()
                            .map(|(key, value)| entry(A::Identity, key, value, P::Derived)),
                    ),
                    None => entries.extend(
                        close_debt_keys
                            .iter()
                            .map(|key| entry(A::Identity, key, "unknown", P::Unknown)),
                    ),
                }
            }
            _ => entries.extend(
                close_debt_keys
                    .iter()
                    .map(|key| entry(A::Identity, key, "not_applicable", P::Derived)),
            ),
        }
        for item in &entries {
            if !CONFIGURATION_KEYS.contains(&(item.axis, item.key.as_str())) {
                return Err(store_failure(anyhow::anyhow!(
                    "configuration key outside the closed set"
                )));
            }
        }
        let body = HumanConfigurationV1 {
            version: 1,
            context_id: context.id.clone(),
            authorization_version: context.authorization_version.clone(),
            evaluated_at: crate::broker_registry::format_time(chrono::Utc::now()),
            entries,
            read_receipt: facts.read_receipt,
        };
        unredacted(&proof, &body)?;
        Ok(Json(body))
    })
    .await
}

/// The dashboard relays to this owned-only route. Reject the legacy profile
/// before authenticating or reading any part of the submission body.
pub(super) async fn change_owned_membership(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<HumanMembershipChangeReceiptV1>> {
    if state.owned_human.is_none() {
        return Err(super::super::human_sources::unavailable());
    }
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let path = Path::<String>::from_request_parts(&mut parts, &state).await;
    let headers = parts.headers.clone();
    change_membership(
        VerifiedWriterHuman(proof),
        State(state),
        headers,
        path,
        Request::from_parts(parts, body),
    )
    .await
}

/// `POST /api/v1/human/admin/memberships/{membership_id}`: a delegated change
/// of one existing membership of the reader's organization. The authenticated
/// administrator is the actor; the identity mutation and its audit are durable
/// before the receipt is returned. A replay of the same operation returns the
/// same receipt; a different change under the same operation is a conflict.
/// On the owned profile the change runs under the source's write epoch.
pub(super) async fn change_membership(
    VerifiedWriterHuman(proof): VerifiedWriterHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> ApiResult<Json<HumanMembershipChangeReceiptV1>> {
    let Path(membership_id) = path.map_err(|_| invalid_membership_request())?;
    let (_, change) = membership_change_body(request).await?;
    let expected_revision: u64 = change
        .expected_revision
        .parse()
        .map_err(|_| invalid_membership_request())?;
    let selected = headers.clone();
    run_human_writer(&state, &proof, Some(&selected), move |state, proof| {
        let (_, tenant, scope) = selected_context_for_writer(&state, &proof, &headers)?;
        let store = tenant.store.sqlite_api()?;
        let receipt = match (&state.owned_human, &proof.source) {
            (Some(owned), HumanProofSource::Local(source)) => {
                owned.change_membership(*source, store, &scope, &membership_id, &change)?
            }
            (Some(_), _) => return Err(super::super::human_sources::unavailable()),
            (None, _) => store
                .human_change_membership(&scope, &membership_id, &change)
                .map_err(membership_change_failure)?,
        };
        // The change bumped the authorization revision, so the selecting
        // context is no longer current: publication checks the credential.
        reauthenticate_for_writer(&state, &proof)?;
        Ok(Json(HumanMembershipChangeReceiptV1 {
            version: 1,
            operation_id: receipt.operation_id,
            membership_id,
            membership_revision: (expected_revision + 1).to_string(),
            authorization_revision: receipt.authorization_revision.to_string(),
            audit_seq: receipt.audit_seq.to_string(),
        }))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantQuery {
    resource_kind: ResourceKindV1,
    resource_id: String,
}

/// `GET /api/v1/human/admin/grants?resource_kind=&resource_id=`: the grant of
/// one resource of the context's organization, with its share list, for the
/// administrator who may change it. Recorded as the `grants` read.
pub(super) async fn grant(
    proof: VerifiedHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    query: Result<Query<GrantQuery>, axum::extract::rejection::QueryRejection>,
) -> ApiResult<Json<HumanGrantV1>> {
    // RT-04: Enforce selected context and ManageGrants+ReadMemberships RBAC BEFORE
    // validating query parameters so unauthorized callers receive 403, never 400.
    let parsed_query = query.ok().map(|Query(q)| q);
    let selected = headers.clone();
    run_human(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context(&state, &proof, &headers)?;
        if scope.mode() != ContextModeV1::Administration
            || !scope.has_capability(HumanCapabilityV1::ManageGrants)
            || !scope.has_capability(HumanCapabilityV1::ReadMemberships)
        {
            return Err(failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "This context does not permit reading resource grants.",
                "review_permissions",
            ));
        }
        let query = parsed_query.ok_or_else(invalid_request)?;
        let resource = ResourceRefV1 {
            kind: query.resource_kind,
            resource_id: query.resource_id,
        };
        let frame =
            crate::audit::HumanGrantFrameV1::new(&context.id, &context.authorization_version)
                .map_err(store_failure)?;
        let store = tenant.store.sqlite_api()?;
        let body = if let Some(owned) = &state.owned_human {
            let source = owned_context_source(&state, &proof, &tenant)?;
            owned.grant(source, store, &scope, &frame, &resource, &proof.redactor)?
        } else {
            store
                .human_grant(&scope, &frame, &resource, &proof.redactor)
                .map_err(store_failure)?
        };
        unredacted(&proof, &body)?;
        publish_check(
            &state,
            &proof,
            &headers,
            &context.id,
            &context.authorization_version,
        )?;
        Ok(Json(body))
    })
    .await
}

/// Owned-only dashboard forwarding. Check the profile before authentication or
/// body extraction, then use the same authority and receipt as the direct POST.
pub(super) async fn change_owned_grant(
    State(state): State<GatewayState>,
    request: Request,
) -> ApiResult<Json<HumanGrantChangeReceiptV1>> {
    if state.owned_human.is_none() {
        return Err(super::super::human_sources::unavailable());
    }
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let headers = parts.headers.clone();
    let (_, change) = grant_change_body(Request::from_parts(parts, body)).await?;
    change_grant_parsed(proof, state, headers, change).await
}

/// `POST /api/v1/human/admin/grants`: a delegated replacement of the shares
/// of one existing grant of the context's organization. Durable with its
/// audit before the receipt; exact replay returns the same receipt.
pub(super) async fn change_grant(
    VerifiedWriterHuman(proof): VerifiedWriterHuman,
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request: Request,
) -> ApiResult<Json<HumanGrantChangeReceiptV1>> {
    let (_, change) = grant_change_body(request).await?;
    change_grant_parsed(proof, state, headers, change).await
}

async fn change_grant_parsed(
    proof: VerifiedHuman,
    state: GatewayState,
    headers: HeaderMap,
    change: HumanGrantChangeV1,
) -> ApiResult<Json<HumanGrantChangeReceiptV1>> {
    let expected_revision: u64 = change
        .expected_revision
        .parse()
        .map_err(|_| invalid_grant_request())?;
    let selected = headers.clone();
    run_human_writer(&state, &proof, Some(&selected), move |state, proof| {
        let (_, tenant, scope) = selected_context_for_writer(&state, &proof, &headers)?;
        let store = tenant.store.sqlite_api()?;
        let receipt = match (&state.owned_human, &proof.source) {
            (Some(owned), HumanProofSource::Local(source)) => {
                owned.change_grant(*source, store, &scope, &change)?
            }
            (Some(_), _) => return Err(super::super::human_sources::unavailable()),
            (None, _) => store
                .human_change_grant(&scope, &change)
                .map_err(grant_change_failure)?,
        };
        reauthenticate_for_writer(&state, &proof)?;
        Ok(Json(HumanGrantChangeReceiptV1 {
            version: 1,
            operation_id: receipt.operation_id,
            resource: change.resource,
            grant_revision: (expected_revision + 1).to_string(),
            authorization_revision: receipt.authorization_revision.to_string(),
            audit_seq: receipt.audit_seq.to_string(),
        }))
    })
    .await
}

/// Bound of one operator settlement submission.
pub(super) const OPERATOR_SETTLE_BODY_MAX_BYTES: usize = 8 * 1024;

pub(super) fn invalid_settlement_request() -> (StatusCode, Json<Value>) {
    failure(
        StatusCode::BAD_REQUEST,
        "invalid_settlement_request",
        "The operator settlement request is invalid. Name one canonical worker and send a version 1 declared settlement request.",
        "retry",
    )
}

/// `POST /api/v1/human/owned/admin/workers/{id}/settle`: nominative operator
/// settlement of a never-claimed owned worker whose attributed broker
/// incarnation can no longer present (revoked or replaced by a later grant).
/// Authenticates, validates `Administration` + `SettleExecution` context,
/// local proof source, SQLite store, discovery generation/writer epoch, and
/// canonical worker UUID BEFORE polling the request body; then revalidates
/// credential, membership, and discovery generation inside the committing
/// SQLite `Business` transaction (`run-2 D2`).
pub(super) async fn owned_operator_settle(
    State(state): State<GatewayState>,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
    request: Request,
) -> ApiResult<Json<crate::control::MutationResultV1>> {
    use crate::broker_registry::owned_reservation::{
        OwnedSettlementProvenanceV1, OwnedSettlementRequestV1,
    };
    if state.owned_human.is_none() {
        return Err(super::super::human_sources::unavailable());
    }
    let (mut parts, body) = request.into_parts();
    let proof = VerifiedHuman::from_request_parts_for_writer(&mut parts, &state).await?;
    let HumanProofSource::Local(source) = proof.source else {
        return Err(super::super::human_sources::unavailable());
    };
    let headers = parts.headers.clone();
    // Pre-body authorization, SQLite profile, health, and discovery-generation
    // preflight: 401/403/503 fail closed without polling the request body.
    let preflight_selected = headers.clone();
    let preflight_headers = headers.clone();
    run_human_writer(
        &state,
        &proof,
        Some(&preflight_selected),
        move |state, proof| {
            let (_, tenant, scope) =
                selected_context_for_writer(&state, &proof, &preflight_headers)?;
            if scope.mode() != ContextModeV1::Administration
                || !scope.has_capability(HumanCapabilityV1::SettleExecution)
            {
                return Err(failure(
                    StatusCode::FORBIDDEN,
                    "permission_denied",
                    "This context does not hold SettleExecution in Administration mode.",
                    "review_permissions",
                ));
            }
            let store = tenant.store.sqlite_api()?;
            let owned = state
                .owned_human
                .as_ref()
                .ok_or_else(super::super::human_sources::unavailable)?;
            owned.verify_writer_generation(source, store)?;
            Ok(())
        },
    )
    .await?;
    // Validate the canonical worker path parameter after authentication and
    // authorization, and strictly before reading/deserializing the body.
    let Path(worker_param) = path.map_err(|_| invalid_settlement_request())?;
    let worker_id = crate::control::session_control::canonical_uuid(&worker_param)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or_else(invalid_settlement_request)?
        .to_string();
    let (_, settlement) = delegated_change_body::<OwnedSettlementRequestV1>(
        Request::from_parts(parts, body),
        OPERATOR_SETTLE_BODY_MAX_BYTES,
        invalid_settlement_request,
    )
    .await?;
    if settlement.validate().is_err()
        || settlement.worker_id != worker_id
        || settlement.provenance != OwnedSettlementProvenanceV1::Declared
    {
        return Err(invalid_settlement_request());
    }
    let selected = headers.clone();
    run_human_writer(&state, &proof, Some(&selected), move |state, proof| {
        let (context, tenant, scope) = selected_context_for_writer(&state, &proof, &headers)?;
        if scope.mode() != ContextModeV1::Administration
            || !scope.has_capability(HumanCapabilityV1::SettleExecution)
        {
            return Err(failure(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "This context does not hold SettleExecution in Administration mode.",
                "review_permissions",
            ));
        }
        let store = tenant.store.sqlite_api()?;
        let owned = state
            .owned_human
            .as_ref()
            .ok_or_else(super::super::human_sources::unavailable)?;
        let result = owned.operator_settle(
            source,
            store,
            &scope,
            &proof.credential.credential_id,
            &settlement,
            &|| session_still_authorized(&state, &proof, &context),
        )?;
        reauthenticate_for_writer(&state, &proof)?;
        unredacted(&proof, &result)?;
        Ok(Json(result))
    })
    .await
}
