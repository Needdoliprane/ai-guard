//! Attribution of an owned supervised reservation (`broker_reservation_owned_v1`)
//! in the supervision record (version 3).
//!
//! The reservation event links tenant, namespace, source, broker and
//! incarnation to the operation, worker, attempt and runtime authority. This
//! module checks that link three times: against the registry and binding
//! history before the event when the source is replayed at open, against the
//! current registry, binding and session grant when the worker's first start
//! is claimed, and from a consumed claim back to the exact reservation receipt
//! when an execution is reopened by its `start_operation_id`.
//!
//! The open-time replay does not re-derive the historical session grant: that
//! would scan the identity journal for each reservation. The grant revision
//! retained in the attribution was checked at commit; the current grant is
//! checked again at the first claim.
use super::*;
use crate::{
    broker_registry::{
        BrokerRegistryFailureV1, BrokerRuntimeKindV1, BrokerV1,
        owned_reservation::OwnedReservationAttributionV1,
    },
    identity::{
        HumanAccountV1, HumanCapabilityV1, MembershipV1, ResourceGrantV1, ResourceKindV1,
        ResourceRefV1,
    },
    workload::{WorkloadBinding, WorkloadSubjectV1},
};

fn permission(ok: bool) -> anyhow::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(BrokerRegistryFailureV1::PermissionDenied.into())
    }
}

fn broker_covers(
    broker: &BrokerV1,
    attribution: &OwnedReservationAttributionV1,
    at: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<bool> {
    Ok(!broker.revoked
        && broker.broker_id == attribution.broker_id
        && broker.incarnation_id == attribution.incarnation_id
        && broker.credential_id == attribution.credential_id
        && broker.grant_revision == attribution.grant_revision
        && at < crate::broker_registry::parse_time(&broker.not_after)?
        && attribution.runtime_kind != BrokerRuntimeKindV1::Kubernetes
        && broker.authorities.iter().any(|authority| {
            authority.authority_id == attribution.authority_id
                && authority.runtime_kind == attribution.runtime_kind
        }))
}

fn binding_covers(
    binding: &WorkloadBinding,
    attribution: &OwnedReservationAttributionV1,
    at: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<bool> {
    Ok(binding.credential_id == attribution.credential_id
        && !binding.revoked
        && at >= crate::broker_registry::parse_time(&binding.updated_at)?
        && at < crate::broker_registry::parse_time(&binding.expires_at)?
        && matches!(
            &binding.subject,
            WorkloadSubjectV1::Broker { broker_id, incarnation_id }
                if broker_id == &attribution.broker_id
                    && incarnation_id == &attribution.incarnation_id
        ))
}

/// Open-time replay of one attribution: the tenant binding, the event's
/// session, and the broker grant and credential binding retained before the
/// event, at the verified control time.
pub(in crate::audit) fn replay_attribution(
    db: &Connection,
    stored: &StoredEvent,
    attribution: &OwnedReservationAttributionV1,
) -> anyhow::Result<()> {
    let tenant: String = db.query_row(
        "SELECT tenant_id FROM tenant_binding WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    // A reservation names its worker's session; a durable refusal has no
    // worker, so its event carries no session.
    let session = stored.event.session_id.as_deref();
    invalid(
        attribution.tenant_id == tenant
            && match attribution.worker_id {
                Some(_) => session == Some(attribution.session_id.as_str()),
                None => session.is_none(),
            }
            && stored.event.source == "gateway"
            && stored.event.provenance == "observed",
    )?;
    let at = crate::broker_registry::parse_time(&attribution.verified_at)?;
    let broker = crate::audit::broker_registry::broker_at(db, &attribution.broker_id, stored.seq)?
        .ok_or(ControlFailure::InvalidRequest)?;
    invalid(broker_covers(&broker, attribution, at)?)?;
    let binding =
        crate::audit::workload::prefix_binding(db, &attribution.credential_id, stored.seq)?
            .ok_or(ControlFailure::InvalidRequest)?;
    invalid(
        binding.revision == attribution.binding_revision
            && binding_covers(&binding, attribution, at)?,
    )
}

/// Current nominative Session grant of the tenant, from the identity
/// projection of the caller's transaction. Absence is `None`.
pub(in crate::audit) fn current_session_grant(
    db: &Connection,
    tenant: &str,
    session_id: &str,
) -> anyhow::Result<Option<ResourceGrantV1>> {
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: session_id.to_owned(),
    };
    let grant: Option<ResourceGrantV1> = crate::audit::identity::json_row(
        db,
        "SELECT payload_json FROM identity_resources WHERE resource_key=?1",
        &resource.key()?,
    )?;
    let Some(grant) = grant else {
        return Ok(None);
    };
    grant.validate()?;
    Ok((grant.active && grant.tenant_id == tenant && grant.resource == resource).then_some(grant))
}

/// Effect-point revalidation of the session's initiator (decision of 29
/// November 2026 on broker-driven effects): the owner of the nominative
/// Session grant is an active account with an active membership of the
/// tenant, in the grant's organization, that still holds `LaunchSession`.
/// Only a local initiator is admitted for now: the current admitted OIDC
/// session and its launch ceiling must be re-checked before any effect, and
/// the identity lot does not expose that check yet. Any other owner is
/// refused, so an SSO-initiated session cannot drive a reservation or claim.
pub(in crate::audit) fn require_initiator(
    db: &Connection,
    tenant: &str,
    grant: &ResourceGrantV1,
) -> anyhow::Result<()> {
    permission(matches!(
        grant.owner,
        crate::identity::PrincipalRefV1::HumanLocal { .. }
    ))?;
    let principal = grant.owner.key()?;
    let account: Option<HumanAccountV1> = crate::audit::identity::json_row(
        db,
        "SELECT payload_json FROM identity_accounts WHERE principal_key=?1",
        &principal,
    )?;
    permission(account.is_some_and(|account| account.active))?;
    let membership: Option<MembershipV1> = db
        .query_row(
            "SELECT payload_json FROM identity_memberships
             WHERE principal_key=?1 AND organization_scope=?2",
            params![principal, grant.organization_scope],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|json| serde_json::from_str(&json))
        .transpose()?;
    let Some(membership) = membership else {
        return Err(BrokerRegistryFailureV1::PermissionDenied.into());
    };
    membership.validate()?;
    permission(
        membership.active
            && membership.tenant_id == tenant
            && membership.principal.key()? == principal
            && membership.organization_scope == grant.organization_scope
            && membership
                .capabilities
                .contains(&HumanCapabilityV1::LaunchSession),
    )
}

/// The attribution of a worker reserved through the owned profile, or `None`
/// for a worker of another rail. A malformed or divergent admission record is
/// an error, never an absence.
pub(in crate::audit) fn worker_attribution(
    db: &Connection,
    worker: &WorkerV1,
) -> anyhow::Result<Option<(StoredEvent, Record)>> {
    // Only a supervision transition can be an owned reservation; another
    // rail's admission keeps its own decoder and is never attributed here.
    let kind: Option<String> = db
        .query_row(
            "SELECT e.kind FROM worker_mutations m JOIN events e ON e.seq=m.event_seq
             WHERE m.operation_id=?1",
            [&worker.admission_operation_id],
            |row| row.get(0),
        )
        .optional()?;
    if kind.as_deref() != Some(admission_codec::KIND) {
        return Ok(None);
    }
    let Some((stored, record)) = load_record(db, &worker.admission_operation_id)? else {
        return Ok(None);
    };
    if !matches!(record.input, Input::OwnedAdmission(_)) {
        return Ok(None);
    }
    let (_, legacy, attribution) = record.owned_admission()?;
    let reserved = legacy.worker.as_ref().ok_or(ControlFailure::Conflict)?;
    conflict(
        reserved.worker_id == worker.worker_id
            && reserved.attempt.attempt_id == worker.attempt.attempt_id
            && attribution.worker_id.as_deref() == Some(worker.worker_id.as_str()),
    )?;
    Ok(Some((stored, record)))
}

/// The attribution is still current for a new execution step: the same
/// broker incarnation and grant (not revoked, not expired, still covering the
/// runtime authority), an active binding of the same credential for that
/// incarnation (a rotated binding revision stays admitted), and the current
/// nominative Session grant. Any revocation closes the operation.
pub(in crate::audit) fn require_current(
    db: &Connection,
    tenant: &str,
    attribution: &OwnedReservationAttributionV1,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<()> {
    let broker: Option<BrokerV1> = db
        .query_row(
            "SELECT payload_json FROM broker_registry_brokers WHERE broker_id=?1",
            [&attribution.broker_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|json| serde_json::from_str(&json))
        .transpose()?;
    permission(
        broker.is_some_and(|broker| broker_covers(&broker, attribution, now).unwrap_or(false)),
    )?;
    let binding: Option<WorkloadBinding> = db
        .query_row(
            "SELECT payload_json FROM workload_bindings WHERE credential_id=?1",
            [&attribution.credential_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|json| serde_json::from_str(&json))
        .transpose()?;
    permission(
        binding.is_some_and(|binding| binding_covers(&binding, attribution, now).unwrap_or(false)),
    )?;
    let grant = current_session_grant(db, tenant, &attribution.session_id)?
        .ok_or(BrokerRegistryFailureV1::PermissionDenied)?;
    require_initiator(db, tenant, &grant)
}

/// A revoked attribution closes the operation: a deterministic conflict,
/// never a retryable unavailability. Other errors keep their class.
pub(in crate::audit) fn closed_as_conflict(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<BrokerRegistryFailureV1>()
        == Some(&BrokerRegistryFailureV1::PermissionDenied)
    {
        ControlFailure::Conflict.into()
    } else {
        error
    }
}

/// The owned attribution of a worker, for the execution-set entries that
/// compare the presented broker with the engaged one in their transaction.
/// `None` for a worker of another rail.
// The execution-set entries (native-session lot) are the consumers.
#[allow(dead_code)]
pub(in crate::audit) fn owned_worker_attribution(
    db: &Connection,
    worker_id: &str,
) -> anyhow::Result<Option<OwnedReservationAttributionV1>> {
    let Some(worker) = load_worker(db, worker_id)? else {
        return Ok(None);
    };
    let Some((_, record)) = worker_attribution(db, &worker)? else {
        return Ok(None);
    };
    let (_, _, attribution) = record.owned_admission()?;
    Ok(Some(attribution.clone()))
}

/// The execution reopened by the `start_operation_id` of its consumed claim:
/// the worker, the claim record and the exact reservation record and
/// receipt. Only an owned reservation answers; any other rail or a claim that
/// does not name its worker is a conflict.
// The owned E3 opening is the production consumer; its route is pending.
#[allow(dead_code)]
pub(in crate::audit) struct OwnedExecution {
    pub(in crate::audit) worker: WorkerV1,
    pub(in crate::audit) claim: (StoredEvent, Record),
    pub(in crate::audit) reservation: (StoredEvent, Record),
}

#[allow(dead_code)]
pub(in crate::audit) fn execution_by_start_operation(
    db: &Connection,
    start_operation_id: &str,
) -> anyhow::Result<Option<OwnedExecution>> {
    uuid(start_operation_id)?;
    let worker_id: Option<String> = db
        .query_row(
            "SELECT worker_id FROM worker_attempts WHERE start_operation_id=?1",
            [start_operation_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(worker_id) = worker_id else {
        return Ok(None);
    };
    let worker = load_worker(db, &worker_id)?.ok_or(ControlFailure::Conflict)?;
    conflict(worker.attempt.start_operation_id.as_deref() == Some(start_operation_id))?;
    let claim = load_record(db, start_operation_id)?.ok_or(ControlFailure::Conflict)?;
    let Input::WorkerClaim(request) = &claim.1.input else {
        return Err(ControlFailure::Conflict.into());
    };
    conflict(
        request.worker_id == worker.worker_id && request.attempt_id == worker.attempt.attempt_id,
    )?;
    let reservation = worker_attribution(db, &worker)?.ok_or(ControlFailure::Conflict)?;
    conflict(reservation.0.seq < claim.0.seq)?;
    Ok(Some(OwnedExecution {
        worker,
        claim,
        reservation,
    }))
}

/// Owned authority of an E3 opening for `worker_id`/`attempt_id`: the claim
/// consumed by the worker's attempt, found by its `start_operation_id`, leads
/// to the exact reservation, whose attribution must name the authenticated
/// broker and incarnation and still be current. A historical or foreign
/// reservation never authorizes a fresh opening.
#[allow(dead_code)]
pub(in crate::audit) fn require_opening_authority(
    db: &Connection,
    tenant: &str,
    worker_id: &str,
    attempt_id: &str,
    broker: (&str, &str),
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<OwnedExecution> {
    let worker = load_worker(db, worker_id)?.ok_or(ControlFailure::NotFound)?;
    conflict(worker.attempt.attempt_id == attempt_id)?;
    let start = worker
        .attempt
        .start_operation_id
        .as_deref()
        .ok_or(ControlFailure::Conflict)?;
    let execution = execution_by_start_operation(db, start)?.ok_or(ControlFailure::Conflict)?;
    let (_, _, attribution) = execution.reservation.1.owned_admission()?;
    permission(
        attribution.broker_id == broker.0
            && attribution.incarnation_id == broker.1
            && attribution.attempt_id.as_deref() == Some(attempt_id),
    )?;
    require_current(db, tenant, attribution, now)?;
    Ok(execution)
}
