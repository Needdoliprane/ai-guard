//! Durable publication of a fresh owned MySQL source under the physical lock.
//!
//! The empty target is installed first (see `audit_tables`). Publication then
//! writes the audit genesis, the fresh creation anchor, the control genesis
//! events and their markers, and the singleton in one locked InnoDB transaction.
//! The sentinel stays absent until this transaction; an interrupted publication
//! leaves a partial target that the next attempt refuses. After COMMIT the same
//! locked connection re-reads the published prefix in a new snapshot before any
//! receipt. Opening an existing source also requires verification of any later
//! history.

use super::super::fresh_anchor::{FreshAnchorDraft, FreshAnchorRequestV1};
use super::super::{OwnedAuditLock, decode_row, driver_error};
use super::{CheckedEmptyTarget, audit_manifest, control_genesis};
use crate::audit::{
    MAX_REVIEW_BINDING_RECORD_BYTES, ReviewBindingProjection, ReviewBindingRow,
    decision_codec::{self, DecisionFailure},
    event_codec::prepare_event,
    supervision_admission,
};
use crate::broker_registry::parse_time;
use crate::model::Event;
use crate::mysql_storage::{
    audit::{
        AuditChainMismatch, AuditHead, Binding, EVENTS, EncodedEvent, EventColumns,
        ExpectedAuditBinding, ProjectedEventColumns, decode_event_columns, owned_genesis_event,
        require_owned_genesis,
    },
    decision, worker,
};
use crate::redaction::Redactor;
use anyhow::{Context, Result, anyhow, ensure};
use mysql_async::{Conn, IsolationLevel, Row, Transaction, TxOpts, prelude::Queryable};
use uuid::Uuid;

/// The audit genesis and creation anchor retain their original positions.
const ORIGIN_EVENTS: usize = 2;

/// Publish the origin and mandatory control projections on the connection
/// that proved the empty manifest. Commit only after in-transaction replay.
pub(super) async fn publish(
    target: CheckedEmptyTarget<'_>,
    version: u16,
    draft: &FreshAnchorDraft<'_>,
    tenant: &str,
    namespace: Uuid,
    redactor: &Redactor,
) -> Result<AuditHead> {
    let CheckedEmptyTarget { conn, lock } = target;
    draft.require_locked_target(lock)?;
    ensure!(
        matches!(version, 14 | 15),
        "invalid MySQL owned audit format"
    );
    let request = draft.request();
    ensure!(
        request.schema_version == version
            && request.tenant_id == tenant
            && request.namespace_id == namespace,
        "MySQL fresh anchor request differs from the selected publication"
    );
    let namespace = namespace.to_string();

    let mut options = TxOpts::new();
    options
        .with_readonly(false)
        .with_isolation_level(IsolationLevel::RepeatableRead);
    let mut tx = conn
        .start_transaction(options)
        .await
        .map_err(driver_error)?;
    let prepared = async {
        audit_manifest::verify_empty_in_transaction(&mut tx, lock, version).await?;
        require_durable_writable(&mut tx).await?;
        let mut head = AuditHead::empty();

        let genesis = owned_genesis_event(tenant, &namespace);
        let original = genesis.data.clone();
        let (genesis, payload) = prepare_event(redactor, genesis)
            .map_err(|_| anyhow!("invalid MySQL audit genesis"))?;
        ensure!(
            genesis.data == original,
            "MySQL audit genesis would change under redaction"
        );
        require_owned_genesis(&genesis, tenant, &namespace)?;
        insert_event(&mut tx, &mut head, &genesis, &payload).await?;

        let (anchor, payload) = prepare_event(redactor, draft.event().clone())
            .map_err(|_| anyhow!("invalid MySQL fresh anchor event"))?;
        ensure!(
            serde_json::to_value(&anchor)? == serde_json::to_value(draft.event())?,
            "MySQL fresh anchor would change under redaction"
        );
        insert_event(&mut tx, &mut head, &anchor, &payload).await?;

        control_genesis::seed(&mut tx, &mut head, tenant, &namespace, redactor).await?;

        // The singleton is the last insert: before it the target stays closed.
        tx.exec_drop(
            "INSERT INTO ai_guard_audit_state \
             (singleton, schema_version, tenant_id, namespace_id, head_seq, head_hash, payload_bytes) \
             VALUES (1, ?, ?, ?, ?, ?, ?)",
            (version, tenant, &namespace, head.seq, &head.hash, head.payload_bytes),
        )
        .await
        .map_err(driver_error)?;

        let durable = read_published_binding(&mut tx, version, tenant, &namespace).await?;
        ensure!(
            durable == head,
            "MySQL owned publication head differs from prepared events"
        );
        replay_published_prefix(&mut tx, &durable, draft).await?;
        lock.verify(&mut tx).await?;
        Ok::<_, anyhow::Error>(head)
    }
    .await;
    match prepared {
        Ok(head) => {
            tx.commit().await.map_err(driver_error)?;
            Ok(head)
        }
        Err(error) => {
            tx.rollback().await.map_err(driver_error)?;
            Err(error)
        }
    }
}

/// Verify the same fresh publication under the physical lock in one read-only
/// snapshot. Only the exact initial history and its prepared projections
/// qualify for a fresh-publication receipt.
pub(super) async fn verify_published(
    conn: &mut Conn,
    lock: &OwnedAuditLock,
    draft: &FreshAnchorDraft<'_>,
) -> Result<AuditHead> {
    verify_snapshot(conn, lock, draft, AuditRange::Fresh).await
}

/// Inspect the anchored audit chain through its durable head and verify that
/// stored Review authority references and runner binding rows match the chain.
/// The authority snapshot, incarnation semantics and writer epoch require
/// separate checks.
pub(super) async fn verify_anchored_chain(
    conn: &mut Conn,
    lock: &OwnedAuditLock,
    draft: &FreshAnchorDraft<'_>,
) -> Result<AuditHead> {
    verify_snapshot(conn, lock, draft, AuditRange::History).await
}

enum AuditRange {
    Fresh,
    History,
}

async fn verify_snapshot(
    conn: &mut Conn,
    lock: &OwnedAuditLock,
    draft: &FreshAnchorDraft<'_>,
    range: AuditRange,
) -> Result<AuditHead> {
    draft.require_locked_target(lock)?;
    let request = draft.request();
    let version = request.schema_version;
    let namespace = request.namespace_id.to_string();
    let mut options = TxOpts::new();
    options
        .with_readonly(true)
        .with_isolation_level(IsolationLevel::RepeatableRead);
    let mut tx = conn
        .start_transaction(options)
        .await
        .map_err(driver_error)?;
    let verified = async {
        audit_manifest::pin_history_tables(&mut tx, version).await?;
        audit_manifest::verify_structure(&mut tx, lock, version).await?;
        let head = read_published_binding(&mut tx, version, &request.tenant_id, &namespace).await?;
        match range {
            AuditRange::Fresh => {
                replay_published_prefix(&mut tx, &head, draft).await?;
            }
            AuditRange::History => {
                let (anchor, bindings) =
                    replay_anchored_chain(&mut tx, &head, draft, AuditRange::History).await?;
                let rows: Vec<Row> = tx
                    .query(
                        "SELECT r.singleton,r.source_id,r.anchor_seq,r.anchor_hash, \
                                r.incarnation_seq,r.incarnation_hash,r.incarnation_revision,e.hash \
                         FROM review_authority_meta r \
                         LEFT JOIN ai_guard_audit_event e ON e.seq=r.incarnation_seq \
                         ORDER BY r.singleton LIMIT 2",
                    )
                    .await
                    .map_err(driver_error)?;
                let references = rows
                    .into_iter()
                    .map(decode_row::<ReviewReferenceColumns>)
                    .collect::<Result<Vec<_>>>()?;
                require_review_references(&references, request.source_id, &anchor, head.seq)?;
                verify_review_bindings(&mut tx, &bindings).await?;
            }
        }
        lock.verify(&mut tx).await?;
        Ok::<_, anyhow::Error>(head)
    }
    .await;
    tx.rollback().await.map_err(driver_error)?;
    verified
}

async fn replay_anchored_chain(
    tx: &mut Transaction<'_>,
    bound: &AuditHead,
    draft: &FreshAnchorDraft<'_>,
    range: AuditRange,
) -> Result<(AuditHead, ReviewBindingProjection)> {
    ensure!(
        bound.seq >= control_genesis::FRESH_HEAD,
        "MySQL owned publication chain length mismatch"
    );
    // One extra row suffices to detect any suffix beyond the declared head.
    // The limit also bounds the cursor drain when a check fails early.
    let limit = u64::try_from(bound.seq)? + 1;
    let mut control = control_genesis::Replay::open(tx).await?;
    let mut decisions = decision::ProjectionReplay::default();
    let mut worker_events = 0;
    let mut result = tx
        .exec_iter(format!("{EVENTS} LIMIT ?"), (limit,))
        .await
        .map_err(driver_error)?;
    let request = draft.request();
    let namespace = request.namespace_id.to_string();
    let replayed = async {
        let missing_origin = "MySQL owned publication chain length mismatch";
        let genesis = result
            .next()
            .await
            .map_err(driver_error)?
            .context(missing_origin)?;
        let anchor = result
            .next()
            .await
            .map_err(driver_error)?
            .context(missing_origin)?;
        let genesis = unindexed_origin(genesis)?;
        let anchor = unindexed_origin(anchor)?;
        let mut time_floor = parse_time(&genesis.2)?.max(parse_time(&anchor.2)?);
        let anchor = verify_owned_origin_prefix([genesis, anchor], draft)?;
        let mut head = anchor.clone();
        let mut bindings = ReviewBindingProjection::default();
        while let Some(row) = result.next().await.map_err(driver_error)? {
            let (
                seq,
                id,
                received,
                prev,
                hash,
                payload,
                request_id,
                phase,
                request_hash,
                worker_request,
            ): ProjectedEventColumns = decode_row(row)?;
            let (next, event) =
                verify_owned_tail_row(head, (seq, id, received, prev, hash, payload), bound)?;
            control.observe(&event.stored, &request.tenant_id, &namespace, time_floor)?;
            time_floor = time_floor.max(parse_time(&event.stored.received_at)?);
            bindings.observe_for_source(
                &event.stored,
                &request.tenant_id,
                request.source_id,
                request.namespace_id,
            )?;
            let kind = event.stored.event.kind.as_str();
            if matches!(kind, worker::KIND | supervision_admission::KIND) {
                worker_events += 1;
            }
            // The other event families have their own replay contracts.
            // An index attached to any of those events still fails the
            // shared decision verifier.
            if kind == decision_codec::KIND
                || request_id.is_some()
                || phase.is_some()
                || request_hash.is_some()
            {
                decisions.observe(
                    event.stored,
                    request_id,
                    phase,
                    request_hash,
                    worker_request,
                )?;
            }
            head = next;
        }
        Ok::<_, anyhow::Error>((anchor, head, bindings, time_floor))
    }
    .await;
    // Finish the cursor even on a row error, preserving that first failure.
    let drained = result.drop_result().await.map_err(driver_error);
    let (anchor, head, bindings, time_floor) = replayed?;
    drained?;
    require_owned_head(&head, bound)?;
    match range {
        // Fresh has only the five required events. The expected worker and
        // decision projections are empty, as are the other non-control tables.
        AuditRange::Fresh => {
            audit_manifest::require_empty_projections(tx, request.schema_version).await?;
        }
        AuditRange::History => {
            decisions.verify_count(tx).await?;
            worker::verify_projections(tx, &namespace, worker_events, decisions.worker_history())
                .await?;
        }
    }
    control.verify(tx, time_floor).await?;
    Ok((anchor, bindings))
}

fn unindexed_origin(row: Row) -> Result<EventColumns> {
    let (seq, id, received, prev, hash, payload, request_id, phase, request_hash, _):
        ProjectedEventColumns = decode_row(row)?;
    ensure!(
        request_id.is_none() && phase.is_none() && request_hash.is_none(),
        DecisionFailure::AmbiguousHistory
    );
    Ok((seq, id, received, prev, hash, payload))
}

async fn verify_review_bindings(
    tx: &mut Transaction<'_>,
    bindings: &ReviewBindingProjection,
) -> Result<()> {
    const MISMATCH: &str = "MySQL Review binding projection differs from the verified audit chain";
    // The snapshot is a member of the bounded record. Return NULL for a
    // larger blob, and read at most one more row than the replay produced.
    let limit = u64::try_from(bindings.row_count())? + 1;
    let mut result = tx
        .exec_iter(
            "SELECT binding_id,credential_id,tenant_id,active,binding_revision,policy_revision, \
                    CASE WHEN OCTET_LENGTH(snapshot_json) <= ? THEN snapshot_json END, \
                    snapshot_hash,last_event_seq \
             FROM runner_review_bindings ORDER BY binding_id LIMIT ?",
            (MAX_REVIEW_BINDING_RECORD_BYTES as u64, limit),
        )
        .await
        .map_err(driver_error)?;
    let verified = async {
        let mut expected = bindings.rows();
        while let Some(row) = result.next().await.map_err(driver_error)? {
            let wanted = expected.next().context(MISMATCH)??;
            let (
                binding_id,
                credential_id,
                tenant_id,
                active,
                binding_revision,
                policy_revision,
                snapshot_json,
                snapshot_hash,
                last_event_seq,
            ): (
                String,
                String,
                String,
                u8,
                i64,
                i64,
                Option<String>,
                String,
                i64,
            ) = decode_row(row)?;
            ensure!(active <= 1, MISMATCH);
            let actual = ReviewBindingRow {
                binding_id,
                credential_id,
                tenant_id,
                active: active == 1,
                binding_revision,
                policy_revision,
                snapshot_json: snapshot_json.context(MISMATCH)?,
                snapshot_hash,
                last_event_seq,
            };
            ensure!(actual == wanted, MISMATCH);
        }
        ensure!(expected.next().is_none(), MISMATCH);
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let drained = result.drop_result().await.map_err(driver_error);
    verified?;
    drained?;
    Ok(())
}

type ReviewReferenceColumns = (
    u8,
    Vec<u8>,
    i64,
    Vec<u8>,
    Option<i64>,
    Option<Vec<u8>>,
    i64,
    Option<Vec<u8>>,
);

fn require_review_references(
    rows: &[ReviewReferenceColumns],
    source_id: Uuid,
    anchor: &AuditHead,
    verified_head_seq: i64,
) -> Result<()> {
    match rows {
        [] => Ok(()),
        [
            (singleton, source, seq, hash, incarnation_seq, incarnation_hash, revision, event_hash),
        ] => {
            ensure!(
                *singleton == 1
                    && source.as_slice() == source_id.to_string().as_bytes()
                    && *seq == anchor.seq
                    && hash.as_slice() == anchor.hash.as_bytes(),
                "MySQL Review authority reference differs from the creation anchor"
            );
            // Replay established every sequence from 1 through this head.
            ensure!(
                incarnation_seq.is_none_or(|seq| (1..=verified_head_seq).contains(&seq)),
                "MySQL Review authority incarnation reference is outside the verified audit chain"
            );
            let matches_incarnation = match (incarnation_seq, incarnation_hash, event_hash) {
                (None, None, None) => *revision == 0,
                (Some(seq), Some(recorded), Some(verified)) => {
                    // Each revision requires a separate event after the creation anchor.
                    (1..=(*seq - anchor.seq)).contains(revision) && recorded == verified
                }
                _ => false,
            };
            ensure!(
                matches_incarnation,
                "MySQL Review authority incarnation receipt differs from the verified audit chain"
            );
            Ok(())
        }
        _ => Err(anyhow!("MySQL Review authority singleton is not unique")),
    }
}

async fn require_durable_writable(tx: &mut Transaction<'_>) -> Result<()> {
    let row = tx
        .query_first::<Row, _>(
            "SELECT @@GLOBAL.innodb_flush_log_at_trx_commit, @@GLOBAL.read_only, \
             @@GLOBAL.super_read_only, @@SESSION.foreign_key_checks, @@SESSION.unique_checks",
        )
        .await
        .map_err(driver_error)?
        .context("MySQL owned durability settings unavailable")?;
    ensure!(
        decode_row::<(u64, u8, u8, u8, u8)>(row)? == (1, 0, 0, 1, 1),
        "MySQL owned publication requires writable durable InnoDB"
    );
    Ok(())
}

pub(super) async fn insert_event(
    tx: &mut Transaction<'_>,
    head: &mut AuditHead,
    event: &Event,
    payload: &str,
) -> Result<()> {
    let received = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let next = head.extended(&received, payload)?;
    let prev_hash = std::mem::replace(head, next).hash;
    tx.exec_drop(
        "INSERT INTO ai_guard_audit_event (seq,event_id,received_at,prev_hash,hash,payload) \
         VALUES (?,?,?,?,?,?)",
        (
            head.seq, &event.id, &received, &prev_hash, &head.hash, payload,
        ),
    )
    .await
    .map_err(driver_error)?;
    Ok(())
}

/// Read the unique singleton and bind it to the configured format and tenant.
async fn read_published_binding(
    tx: &mut Transaction<'_>,
    version: u16,
    tenant: &str,
    namespace: &str,
) -> Result<AuditHead> {
    let row = tx
        .query_first::<Row, _>(
            "SELECT schema_version,tenant_id,namespace_id,head_seq,head_hash,payload_bytes \
             FROM ai_guard_audit_state WHERE singleton=1",
        )
        .await
        .map_err(driver_error)?
        .context("MySQL owned publication singleton is absent")?;
    let bound = Binding::decode(
        row,
        ExpectedAuditBinding::Owned {
            version,
            tenant,
            namespace,
        },
    )?;
    ensure!(bound.head.seq > 0, "MySQL owned publication head is empty");
    crate::control::hash(&bound.head.hash)?;
    Ok(bound.head)
}

/// Verify the entire history of a source that has just been published.
async fn replay_published_prefix(
    tx: &mut Transaction<'_>,
    bound: &AuditHead,
    draft: &FreshAnchorDraft<'_>,
) -> Result<()> {
    ensure!(
        bound.seq == control_genesis::FRESH_HEAD,
        "MySQL owned publication prefix is not the fresh source"
    );
    replay_anchored_chain(tx, bound, draft, AuditRange::Fresh).await?;
    Ok(())
}

/// Verify ordered stored rows through the declared head. Only the origin
/// records and the current head are retained while replay advances.
#[cfg(test)]
fn verify_owned_history(
    rows: impl IntoIterator<Item = Result<EventColumns>>,
    bound: &AuditHead,
    draft: &FreshAnchorDraft<'_>,
) -> Result<()> {
    let mut rows = rows.into_iter();
    let missing_origin = "MySQL owned publication chain length mismatch";
    let genesis = rows.next().context(missing_origin)??;
    let anchor = rows.next().context(missing_origin)??;
    let mut head = verify_owned_origin_prefix([genesis, anchor], draft)?;
    for columns in rows {
        head = verify_owned_tail_row(head, columns?, bound)?.0;
    }
    require_owned_head(&head, bound)
}

fn verify_owned_tail_row(
    head: AuditHead,
    columns: EventColumns,
    bound: &AuditHead,
) -> Result<(AuditHead, EncodedEvent)> {
    ensure!(
        head.seq < bound.seq,
        "MySQL audit row follows the durable head"
    );
    let event = decode_event_columns(columns)?;
    let head = verify_owned_link(&event, head)?;
    Ok((head, event))
}

fn require_owned_head(head: &AuditHead, bound: &AuditHead) -> Result<()> {
    ensure!(head == bound, "MySQL audit head mismatch");
    Ok(())
}

fn verify_owned_link(encoded: &EncodedEvent, head: AuditHead) -> Result<AuditHead> {
    // Fresh preparation preserves its descriptive mismatch contract.
    encoded
        .verify_next_head(head)
        .map_err(|error| match error.downcast::<AuditChainMismatch>() {
            Ok(mismatch) => anyhow::Error::msg(mismatch.reason),
            Err(error) => error,
        })
}

/// Verify the two origin records against the expected draft and return their
/// head. The hash covers the exact stored payload bytes. A caller verifying
/// subsequent history must continue from this head.
fn verify_owned_origin_prefix(
    rows: [EventColumns; ORIGIN_EVENTS],
    draft: &FreshAnchorDraft<'_>,
) -> Result<AuditHead> {
    let request = draft.request();
    let namespace = request.namespace_id.to_string();
    let mut head = AuditHead::empty();
    for columns in rows {
        let encoded = decode_event_columns(columns)?;
        head = verify_owned_link(&encoded, head)?;
        let stored = &encoded.stored;
        if head.seq == 1 {
            require_owned_genesis(&stored.event, &request.tenant_id, &namespace)?;
        } else {
            FreshAnchorRequestV1::verify_stored_origin(
                &stored.event,
                &request.tenant_id,
                &namespace,
                request.schema_version,
                request.server_uuid,
                &request.schema,
            )?;
            ensure!(
                draft.matches_recorded_fact(&encoded)?,
                "MySQL fresh anchor differs from the requested operation"
            );
        }
    }
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::event_codec::digest;
    use crate::mysql_storage::owned_origin::fresh_anchor::ConfiguredTenantNamespace;

    fn origin_request(schema_version: u16) -> FreshAnchorRequestV1 {
        FreshAnchorRequestV1 {
            operation_id: Uuid::from_u128(1),
            schema_version,
            tenant_id: "tenant-qa".into(),
            namespace_id: Uuid::from_u128(2),
            installation_id: Uuid::from_u128(3),
            source_id: Uuid::from_u128(4),
            server_uuid: Uuid::from_u128(5),
            schema: "qa_owned".into(),
        }
    }

    fn origin_draft(request: &FreshAnchorRequestV1) -> Result<FreshAnchorDraft<'_>> {
        request.plan(
            request.schema_version,
            request.server_uuid,
            &request.schema,
            ConfiguredTenantNamespace {
                tenant_id: &request.tenant_id,
                namespace_id: request.namespace_id,
            },
            &Redactor::new(Vec::new()),
        )
    }

    fn encoded_origin_row(seq: i64, previous: String, mut event: Event) -> Result<EventColumns> {
        event.timestamp = "2026-11-25T00:00:00.000Z".into();
        let (event, payload) = prepare_event(&Redactor::new(Vec::new()), event)?;
        let received_at = "2026-11-25T00:00:01.000Z";
        let hash = digest(seq, received_at, &previous, &payload);
        Ok((seq, event.id, received_at.into(), previous, hash, payload))
    }

    fn origin_rows(draft: &FreshAnchorDraft<'_>) -> Result<[EventColumns; 2]> {
        let request = draft.request();
        let genesis = owned_genesis_event(&request.tenant_id, &request.namespace_id.to_string());
        let genesis = encoded_origin_row(1, "0".repeat(64), genesis)?;
        let anchor = encoded_origin_row(2, genesis.4.clone(), draft.event().clone())?;
        Ok([genesis, anchor])
    }

    #[test]
    fn owned_history_replay_requires_an_exact_tail_and_durable_head() -> Result<()> {
        let request = origin_request(14);
        let draft = origin_draft(&request)?;
        let [genesis, anchor] = origin_rows(&draft)?;
        let fresh_head = AuditHead {
            seq: 2,
            hash: anchor.4.clone(),
            payload_bytes: (genesis.5.len() + anchor.5.len()) as u64,
        };
        verify_owned_history(
            [genesis.clone(), anchor.clone()].map(Ok),
            &fresh_head,
            &draft,
        )?;

        let event = Event::new("qa.mysql.history");
        let appended = encoded_origin_row(3, anchor.4.clone(), event.clone())?;
        let head = AuditHead {
            seq: 3,
            hash: appended.4.clone(),
            payload_bytes: fresh_head.payload_bytes + appended.5.len() as u64,
        };
        let rows = [genesis.clone(), anchor.clone(), appended];
        verify_owned_history(rows.clone().map(Ok), &head, &draft)?;

        let other_request = FreshAnchorRequestV1 {
            installation_id: Uuid::from_u128(6),
            ..request.clone()
        };
        let other = origin_draft(&other_request)?;
        let other_anchor = encoded_origin_row(2, genesis.4.clone(), other.event().clone())?;
        let wrong_tail = encoded_origin_row(3, other_anchor.4, event)?;
        let wrong_head = AuditHead {
            hash: wrong_tail.4.clone(),
            ..head.clone()
        };
        let error =
            verify_owned_history([genesis, anchor, wrong_tail].map(Ok), &wrong_head, &draft)
                .expect_err("a suffix from another origin must be refused");
        assert_eq!(error.to_string(), "MySQL audit previous hash mismatch");

        let wrong_bytes = AuditHead {
            payload_bytes: head.payload_bytes + 1,
            ..head.clone()
        };
        let error = verify_owned_history(rows.clone().map(Ok), &wrong_bytes, &draft)
            .expect_err("the durable head must account for the exact payload bytes");
        assert_eq!(error.to_string(), "MySQL audit head mismatch");

        let error = verify_owned_history(rows.map(Ok), &fresh_head, &draft)
            .expect_err("a row beyond the declared durable head must be refused");
        assert_eq!(
            error.to_string(),
            "MySQL audit row follows the durable head"
        );
        Ok(())
    }

    #[test]
    fn owned_review_reference_matches_the_fresh_anchor_before_the_history_tail() -> Result<()> {
        for schema_version in [14, 15] {
            let request = FreshAnchorRequestV1 {
                source_id: Uuid::from_u128(0xabcd),
                ..origin_request(schema_version)
            };
            let draft = origin_draft(&request)?;
            let [genesis, published] = origin_rows(&draft)?;
            let first = encoded_origin_row(3, published.4.clone(), Event::new("qa.mysql.history"))?;
            let tail = encoded_origin_row(4, first.4.clone(), Event::new("qa.mysql.history"))?;
            let source = b"00000000-0000-0000-0000-00000000abcd".to_vec();
            let exact = (
                1,
                source.clone(),
                2,
                published.4.as_bytes().to_vec(),
                None,
                None,
                0,
                None,
            );
            let head = AuditHead {
                seq: 4,
                hash: tail.4.clone(),
                payload_bytes: (genesis.5.len() + published.5.len() + first.5.len() + tail.5.len())
                    as u64,
            };

            let anchor = verify_owned_origin_prefix([genesis, published], &draft)?;
            let (prefix, _) = verify_owned_tail_row(anchor.clone(), first, &head)?;
            let (replayed, _) = verify_owned_tail_row(prefix, tail, &head)?;
            require_owned_head(&replayed, &head)?;
            let verify = |rows: &[ReviewReferenceColumns]| {
                require_review_references(rows, request.source_id, &anchor, head.seq)
            };
            verify(&[])?;
            verify(std::slice::from_ref(&exact))?;

            let tail_hash = replayed.hash.into_bytes();
            let mut linked = exact.clone();
            linked.4 = Some(head.seq);
            linked.5 = Some(tail_hash.clone());
            linked.6 = 1;
            linked.7 = Some(tail_hash.clone());
            verify(std::slice::from_ref(&linked))?;
            linked.6 = 2;
            verify(std::slice::from_ref(&linked))?;

            let mut self_reference = exact.clone();
            self_reference.4 = Some(anchor.seq);
            self_reference.5 = Some(exact.3.clone());
            self_reference.6 = 1;
            self_reference.7 = Some(exact.3.clone());
            assert!(
                verify(&[self_reference]).is_err(),
                "the creation anchor cannot also be an incarnation"
            );

            for (mut row, revision) in
                [(exact.clone(), 1), (linked.clone(), 0), (linked.clone(), 3)]
            {
                row.6 = revision;
                assert!(
                    verify(&[row]).is_err(),
                    "the incarnation revision must fit the events after the creation anchor"
                );
            }

            let mut wrong_hash = linked.clone();
            wrong_hash.5 = Some(exact.3.clone());
            assert!(verify(&[wrong_hash]).is_err());
            let mut missing_hash = linked.clone();
            missing_hash.5 = None;
            assert!(verify(&[missing_hash]).is_err());
            let mut missing_sequence = exact.clone();
            missing_sequence.5 = Some(tail_hash.clone());
            assert!(verify(&[missing_sequence]).is_err());

            for absent_sequence in [0, 5] {
                linked.4 = Some(absent_sequence);
                linked.7 = None;
                let error = verify(std::slice::from_ref(&linked))
                    .expect_err("incarnation reference must resolve in the verified chain");
                assert_eq!(
                    error.to_string(),
                    "MySQL Review authority incarnation reference is outside the verified audit chain"
                );
            }

            for divergent in [
                (1, source.clone(), 3, tail_hash.clone(), None, None, 0, None),
                (1, source.clone(), 3, exact.3.clone(), None, None, 0, None),
                (1, source.clone(), 2, tail_hash, None, None, 0, None),
                (
                    1,
                    b"00000000-0000-0000-0000-00000000ABCD".to_vec(),
                    2,
                    exact.3.clone(),
                    None,
                    None,
                    0,
                    None,
                ),
                (2, source, 2, exact.3.clone(), None, None, 0, None),
            ] {
                assert!(verify(&[divergent]).is_err());
            }
            assert!(verify(&[exact.clone(), exact]).is_err());
        }
        Ok(())
    }

    #[test]
    fn owned_history_rejects_a_coherent_chain_for_another_installation() -> Result<()> {
        for schema_version in [14, 15] {
            let request = origin_request(schema_version);
            let foreign_request = FreshAnchorRequestV1 {
                installation_id: Uuid::from_u128(6),
                ..request.clone()
            };
            let foreign = origin_draft(&foreign_request)?;
            let [genesis, anchor] = origin_rows(&foreign)?;
            let tail = encoded_origin_row(3, anchor.4.clone(), Event::new("qa.mysql.history"))?;
            let head = AuditHead {
                seq: 3,
                hash: tail.4.clone(),
                payload_bytes: (genesis.5.len() + anchor.5.len() + tail.5.len()) as u64,
            };
            let rows = [genesis, anchor, tail];
            verify_owned_history(rows.clone().map(Ok), &head, &foreign)?;
            let error = verify_owned_history(rows.map(Ok), &head, &origin_draft(&request)?)
                .expect_err("the chain's integrity does not establish the requested installation");
            assert_eq!(
                error.to_string(),
                "MySQL fresh anchor differs from the requested operation"
            );
        }
        Ok(())
    }

    #[test]
    fn owned_origin_prefix_returns_the_verified_head_for_both_formats() -> Result<()> {
        for schema_version in [14, 15] {
            let request = origin_request(schema_version);
            let draft = origin_draft(&request)?;
            let rows = origin_rows(&draft)?;
            let expected = AuditHead {
                seq: 2,
                hash: rows[1].4.clone(),
                payload_bytes: (rows[0].5.len() + rows[1].5.len()) as u64,
            };
            assert_eq!(verify_owned_origin_prefix(rows, &draft)?, expected);
        }
        Ok(())
    }

    #[test]
    fn owned_origin_prefix_hashes_the_exact_stored_genesis_bytes() -> Result<()> {
        let request = origin_request(15);
        let draft = origin_draft(&request)?;
        let [mut genesis, _] = origin_rows(&draft)?;
        genesis.5.push('\n');
        genesis.4 = digest(genesis.0, &genesis.2, &genesis.3, &genesis.5);
        let anchor = encoded_origin_row(2, genesis.4.clone(), draft.event().clone())?;
        let expected = AuditHead {
            seq: 2,
            hash: anchor.4.clone(),
            payload_bytes: (genesis.5.len() + anchor.5.len()) as u64,
        };
        assert_eq!(
            verify_owned_origin_prefix([genesis, anchor], &draft)?,
            expected
        );
        Ok(())
    }

    #[test]
    fn owned_origin_prefix_rejects_another_format_or_installation() -> Result<()> {
        let request = origin_request(14);
        let published = origin_draft(&request)?;
        let rows = origin_rows(&published)?;
        let another_format = origin_request(15);
        let another_installation = FreshAnchorRequestV1 {
            installation_id: Uuid::from_u128(6),
            ..request.clone()
        };
        for expected in [another_format, another_installation] {
            assert!(verify_owned_origin_prefix(rows.clone(), &origin_draft(&expected)?).is_err());
        }
        Ok(())
    }

    #[test]
    fn owned_origin_prefix_rejects_a_disconnected_edge_or_changed_head() -> Result<()> {
        let request = origin_request(14);
        let draft = origin_draft(&request)?;
        let [genesis, anchor] = origin_rows(&draft)?;
        let disconnected = encoded_origin_row(2, "f".repeat(64), draft.event().clone())?;
        let mut changed_sequence = anchor.clone();
        changed_sequence.0 = 3;

        let mut changed_head = anchor;
        changed_head.4 = "f".repeat(64);
        for (row, message) in [
            (disconnected, "MySQL audit previous hash mismatch"),
            (changed_sequence, "MySQL audit chain mismatch"),
            (changed_head, "MySQL audit chain mismatch"),
        ] {
            let error = verify_owned_origin_prefix([genesis.clone(), row], &draft)
                .expect_err("divergent audit link must be refused");
            assert_eq!(error.to_string(), message);
            assert!(error.downcast_ref::<AuditChainMismatch>().is_none());
        }
        Ok(())
    }

    #[test]
    fn owned_genesis_binds_the_configured_tenant_and_namespace() {
        let event = owned_genesis_event("tenant-qa", "abcde000-0000-0000-0000-000000000001");
        assert!(
            require_owned_genesis(&event, "tenant-qa", "abcde000-0000-0000-0000-000000000001")
                .is_ok()
        );
        assert!(
            require_owned_genesis(
                &event,
                "tenant-other",
                "abcde000-0000-0000-0000-000000000001"
            )
            .is_err()
        );
        assert!(
            require_owned_genesis(&event, "tenant-qa", "abcde000-0000-0000-0000-000000000002")
                .is_err()
        );
        assert_eq!(event.kind, "control.mysql.audit.genesis");
        assert_eq!(event.source, "mysql-storage");
    }

    #[test]
    fn owned_publication_head_extends_the_closed_chain() {
        let empty = AuditHead::empty();
        assert_eq!(empty.seq, 0);
        assert_eq!(empty.hash, "0".repeat(64));
        let payload = "{\"kind\":\"control.mysql.audit.genesis\"}";
        let received = "2026-11-25T00:00:00.000Z";
        let first = empty.extended(received, payload).unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(first.hash, digest(1, received, &empty.hash, payload));
        assert_eq!(first.payload_bytes, payload.len() as u64);
        let second = first.extended(received, payload).unwrap();
        assert_eq!(second.seq, 2);
        assert_eq!(second.hash, digest(2, received, &first.hash, payload));
        assert_eq!(second.payload_bytes, 2 * payload.len() as u64);
    }

    #[test]
    fn owned_publication_keeps_the_origin_before_the_control_geneses() {
        assert_eq!(ORIGIN_EVENTS, 2);
        assert_eq!(control_genesis::FRESH_HEAD, 5);
    }
}
