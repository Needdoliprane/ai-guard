use super::*;
use crate::audit::fresh_tenant::FreshTenantProfile;
use crate::control::egress_flow::Source16EgressLimitsV1;
use crate::identity::{
    IdentityChangeV1, IdentityMutationV1, PrincipalRefV1, ResourceGrantV1, ResourceKindV1,
    ResourceRefV1,
};
use chrono::{DateTime, Utc};
use std::{fs, os::unix::fs::PermissionsExt};
use uuid::Uuid;

// Start at a real native genesis. Only this fixture appends the typed records;
// the prefix reader does not authenticate a live actor or issue these changes.
struct Journal {
    db: Connection,
    directory: tempfile::TempDir,
    installation: Uuid,
    actor: OperatorActor,
}

impl Journal {
    fn new() -> anyhow::Result<Self> {
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let path = directory.path().join("tenant.sqlite");
        let installation = Uuid::new_v4();
        let source = Store::create_fresh_owned_tenant_with_profile(
            &path,
            "A",
            installation,
            Redactor::new(vec![]),
            10_000,
            AuditCapacityPolicyV1::resolved(10_000),
            FreshTenantProfile::Store16(Source16EgressLimitsV1 {
                max_open_flows: 1,
                max_retained_flows: 2,
            }),
        )?;
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let actor = OperatorActor {
            kind: OperatorActorKind::NominativeOperator,
            source_id: source.source_id,
            principal: PrincipalRefV1::HumanLocal {
                installation_id: installation.to_string(),
                account_id: Uuid::new_v4().to_string(),
            },
            membership_id: Uuid::new_v4().to_string(),
            membership_revision: 1,
            organization_scope: "fixture".into(),
        };
        Ok(Self {
            db,
            directory,
            installation,
            actor,
        })
    }

    fn append(&self, event: Event) -> anyhow::Result<i64> {
        let (event, payload) = event_codec::prepare_event(&Redactor::new(vec![]), event)?;
        let tx = self.db.unchecked_transaction()?;
        let (previous_seq, previous_hash) = audit_head(&tx)?;
        let seq = previous_seq + 1;
        let received = &event.timestamp;
        let hash = event_codec::digest(seq, received, &previous_hash, &payload);
        tx.execute("INSERT INTO events(seq,id,received_at,prev_hash,hash,payload,kind) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![seq,event.id,received,previous_hash,hash,payload,event.kind])?;
        tx.execute(
            "UPDATE quota SET bytes=bytes+?1 WHERE id=1",
            [i64::try_from(payload.len())?],
        )?;
        workload::advance_time_floor(&tx, seq, received)?;
        assert!(Store::check_integrity(&tx)?.valid);
        tx.commit()?;
        Ok(seq)
    }

    fn grant_event(
        &self,
        tenant: &str,
        session_id: &str,
        revision: u64,
        active: bool,
    ) -> anyhow::Result<Event> {
        let mutation = IdentityMutationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            actor: PrincipalRefV1::trusted_control(
                self.installation,
                crate::identity::TrustedControlComponentV1::Installer,
            ),
            change: IdentityChangeV1::ResourceGrant {
                expected_revision: revision - 1,
                grant: ResourceGrantV1 {
                    version: 1,
                    tenant_id: tenant.to_owned(),
                    organization_scope: "fixture".into(),
                    revision,
                    active,
                    resource: ResourceRefV1 {
                        kind: ResourceKindV1::Session,
                        resource_id: session_id.to_owned(),
                    },
                    owner: PrincipalRefV1::HumanLocal {
                        installation_id: self.installation.to_string(),
                        account_id: Uuid::from_u128(42).to_string(),
                    },
                    shares: vec![],
                },
            },
        };
        let record = identity::projection::Record {
            version: 1,
            authorization_revision: revision,
            input_hash: mutation.input_hash()?,
            mutation,
        };
        let mut event = Event::new("control.identity.mutation");
        event.data = serde_json::to_value(record)?;
        Ok(event)
    }

    fn change(&self, tenant: &str, change: Change) -> anyhow::Result<i64> {
        let tenant_ceiling = match &change {
            Change::Replace { tenant_ceiling, .. } => tenant_ceiling.clone(),
            Change::Revoke { .. } => None,
        };
        let record = MutationRecord {
            version: 1,
            tenant_id: tenant.into(),
            actor: self.actor.clone(),
            input_hash: MutationRecord::input_hash(tenant, &self.actor, &change)?,
            after_epoch: change.expected().1 + 1,
            change,
            tenant_ceiling,
        };
        let mut event = Event::new(record.change.kind());
        event.id = record.change.id().to_string();
        event.coverage = "native".into();
        if let EgressPolicySelectorV1::Session(id) = record.change.selector() {
            event.session_id = Some(id.clone());
        }
        event.data = serde_json::to_value(record)?;
        marker(&event)?;
        self.append(event)
    }

    fn unavailable(&self, session: &str, at: DateTime<Utc>, before: i64) -> anyhow::Result<bool> {
        let mut reader = Connection::open_with_flags(
            self.directory.path().join("tenant.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let tx = reader.transaction()?;
        let answer = policy_context_unavailable_at(&tx, session, at, before);
        assert_eq!(tx.total_changes(), 0);
        answer
    }
}

#[test]
fn source16_policy_and_session_revisions_use_only_the_prefix_before_the_refusal()
-> anyhow::Result<()> {
    let journal = Journal::new()?;
    let session_id = Uuid::new_v4().to_string();
    let selector = EgressPolicySelectorV1::session(&session_id)?;
    let at = Utc::now() + chrono::Duration::hours(2);
    let time = u64::try_from(at.timestamp_millis())?;
    let policy =
        |revision, end| EgressPolicyV1::new(revision, 0, end, &[], PolicyLimits::default());
    let tenant_policy = policy(1, time + 60_000)?;
    let ceiling = Ceiling::new(1, 1, tenant_policy.digest())?;
    journal.append(journal.grant_event("A", &session_id, 1, true)?)?;
    journal.change(
        "A",
        EgressReplacePolicyV1::new(
            Uuid::new_v4(),
            EgressPolicySelectorV1::Tenant,
            0,
            0,
            tenant_policy,
            None,
        )?
        .change()?,
    )?;
    let replace = |revision, epoch, end| {
        journal.change(
            "A",
            EgressReplacePolicyV1::new(
                Uuid::new_v4(),
                selector.clone(),
                revision,
                epoch,
                policy(revision + 1, end)?,
                Some(ceiling.clone()),
            )?
            .change()?,
        )
    };
    let initial = replace(0, 0, time)?;
    let renewed = replace(1, 1, time + 30_000)?;
    let revoked = journal.change(
        "A",
        EgressRevokePolicyV1::new(Uuid::new_v4(), selector.clone(), 2, 2)?.change(),
    )?;
    let restored = replace(2, 3, time + 30_000)?;
    let tenant_revoked = journal.change(
        "A",
        EgressRevokePolicyV1::new(Uuid::new_v4(), EgressPolicySelectorV1::Tenant, 1, 1)?.change(),
    )?;
    let tenant_restored = journal.change(
        "A",
        EgressReplacePolicyV1::new(
            Uuid::new_v4(),
            EgressPolicySelectorV1::Tenant,
            1,
            2,
            policy(2, time + 60_000)?,
            None,
        )?
        .change()?,
    )?;
    let disabled = journal.append(journal.grant_event("A", &session_id, 2, false)?)?;
    let check = |before| journal.unavailable(&session_id, at, before);
    assert!(check(initial)?);
    // Revision one expires at this exact millisecond. Revision two extends it.
    assert!(check(renewed)?);
    assert!(!check(renewed + 1)?);
    assert!(!check(revoked)?);
    assert!(check(revoked + 1)?);
    assert!(check(restored)?);
    assert!(!check(tenant_revoked)?);
    assert!(check(tenant_restored)?);
    assert!(!check(tenant_restored + 1)?);
    assert!(!check(disabled)?);
    assert!(check(disabled + 1)?);
    assert!(journal.unavailable(&Uuid::new_v4().to_string(), at, disabled)?);
    assert!(!journal.unavailable(&session_id, at - chrono::Duration::milliseconds(1), renewed)?);

    // This fixture supplied policy events, without publishing either E1
    // operation receipt. It cannot prove an emission even for matching heads.
    use crate::control::egress_flow::{DigestV1, PolicyHeadV1, PolicyPairV1};
    let head = |revision, end| -> anyhow::Result<PolicyHeadV1> {
        Ok(PolicyHeadV1 {
            revision,
            epoch: revision,
            digest: DigestV1::parse(&hex::encode(policy(revision, end)?.digest()))?,
        })
    };
    let expected = PolicyPairV1 {
        tenant: head(1, time + 60_000)?,
        session: head(2, time + 30_000)?,
    };
    let mut reader = Connection::open_with_flags(
        journal.directory.path().join("tenant.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let tx = reader.transaction()?;
    let err = published_policy_receipts_at(&tx, &session_id, &expected, at, revoked).unwrap_err();
    assert_eq!(err.downcast_ref(), Some(&EgressStoreFailure::Integrity));
    let err =
        published_policy_receipts_at(&tx, &session_id, &expected, at, revoked + 1).unwrap_err();
    assert_eq!(err.downcast_ref(), Some(&EgressStoreFailure::Permission));
    assert_eq!(tx.total_changes(), 0);
    Ok(())
}

#[test]
fn source16_policy_prefix_requires_an_intact_session_grant_from_the_bound_tenant()
-> anyhow::Result<()> {
    let journal = Journal::new()?;
    let session = Uuid::new_v4().to_string();
    let at = Utc::now();
    let foreign = journal.append(journal.grant_event("B", &session, 1, true)?)?;
    assert!(journal.unavailable(&session, at, foreign)?);
    assert!(journal.unavailable(&session, at, foreign + 1).is_err());
    let mut malformed = journal.grant_event("A", &session, 1, false)?;
    malformed.data["input_hash"] = "b".repeat(64).into();
    let seq = journal.append(malformed)?;
    assert!(journal.unavailable(&session, at, seq + 1).is_err());
    Ok(())
}

#[test]
fn source16_policy_prefix_separates_missing_context_from_unknown_or_foreign_history()
-> anyhow::Result<()> {
    for foreign in [false, true] {
        let journal = Journal::new()?;
        let session = Uuid::new_v4().to_string();
        let at = Utc::now();
        let seq = if foreign {
            let change = EgressReplacePolicyV1::new(
                Uuid::new_v4(),
                EgressPolicySelectorV1::Tenant,
                0,
                0,
                EgressPolicyV1::new(
                    1,
                    0,
                    u64::try_from(at.timestamp_millis())? + 60_000,
                    &[],
                    PolicyLimits::default(),
                )?,
                None,
            )?
            .change()?;
            journal.change("B", change)?
        } else {
            journal.append(Event::new("control.egress_policy.future_change"))?
        };
        assert!(journal.unavailable(&session, at, seq)?);
        assert!(journal.unavailable(&session, at, seq + 1).is_err());
        assert!(journal.unavailable(&session, at, seq + 2).is_err());
    }
    Ok(())
}
