use super::*;
use crate::control::egress_flow::DigestV1;

// These are receipts returned by the scoped E1 writer on this same Store15.
// The test exercises the shared mutation cursor. Production admits only the
// complete native Store16 origin and a referenced channel emission.
pub(in crate::audit::egress) fn assert_owned_policy_receipts(
    db: &mut Connection,
    tenant: &EgressPolicyReceiptV1,
    session: &EgressPolicyReceiptV1,
    replacement: &EgressPolicyReceiptV1,
    revoked: &EgressPolicyReceiptV1,
) -> anyhow::Result<()> {
    let tx = db.transaction()?;
    let changes = tx.total_changes();
    let (genesis, genesis_seq, _) = replay(&tx)?.genesis.context("missing checked E1 genesis")?;
    let EgressPolicySelectorV1::Session(session_id) = session.selector() else {
        anyhow::bail!("fixture expected a scoped Session receipt");
    };
    let at = crate::broker_registry::parse_time(replacement.received_at())?;
    let select = |id: &str, before: i64| {
        let mut statement = tx.prepare(POLICY_PREFIX)?;
        let mut rows = statement.query(params![genesis_seq, before])?;
        policy_receipts_from_rows(&tx, &genesis, id, at, before, &mut rows)
    };
    assert!(select(session_id, session.event_seq())?.is_none());
    let preceding =
        select(session_id, replacement.event_seq())?.context("missing original policies")?;
    assert_eq!(preceding.0.canonical_bytes()?, tenant.canonical_bytes()?);
    assert_eq!(preceding.1.canonical_bytes()?, session.canonical_bytes()?);
    let latest =
        select(session_id, revoked.event_seq())?.context("missing replacement policies")?;
    assert_eq!(latest.0.canonical_bytes()?, replacement.canonical_bytes()?);
    assert_eq!(latest.1.canonical_bytes()?, session.canonical_bytes()?);
    assert_eq!(revoked.state(), EgressPolicyStateV1::RevokeRequested);
    assert!(select(session_id, revoked.event_seq() + 1)?.is_none());
    assert!(select(&uuid::Uuid::new_v4().to_string(), revoked.event_seq())?.is_none());

    let advertised = |receipt: &EgressPolicyReceiptV1| -> anyhow::Result<PolicyHeadV1> {
        Ok(PolicyHeadV1 {
            revision: receipt.revision(),
            epoch: receipt.after_epoch(),
            digest: DigestV1::parse(receipt.policy_digest())?,
        })
    };
    let expected = PolicyPairV1 {
        tenant: advertised(replacement)?,
        session: advertised(session)?,
    };
    match_policy_receipts(&tx, &latest, &expected)?;
    assert!(match_policy_receipts(&tx, &preceding, &expected).is_err());
    for is_tenant in [true, false] {
        let original = if is_tenant {
            &expected.tenant
        } else {
            &expected.session
        };
        for changed in [
            PolicyHeadV1 {
                revision: original.revision + 1,
                ..original.clone()
            },
            PolicyHeadV1 {
                epoch: original.epoch + 1,
                ..original.clone()
            },
            PolicyHeadV1 {
                digest: DigestV1::of(b"different policy"),
                ..original.clone()
            },
        ] {
            let mut divergent = expected.clone();
            if is_tenant {
                divergent.tenant = changed;
            } else {
                divergent.session = changed;
            }
            let error = match_policy_receipts(&tx, &latest, &divergent).unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&EgressStoreFailure::Integrity));
        }
    }
    // The native entry cannot accept this Store15, including its genuine receipts.
    assert!(
        published_policy_receipts_at(&tx, session_id, &expected, at, revoked.event_seq()).is_err()
    );
    assert_eq!(tx.total_changes(), changes);
    Ok(())
}
