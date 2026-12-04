//! Durable GuardPort v1 / v1.1 (`EXT-GUARD`) audit capability family inside `Store`.
//!
//! Gated by its own genesis event (`control.guard_v1.genesis`), preserving full
//! compatibility across `user_version` 2..=16 while persisting every `/v1/evaluate`
//! and `/v1/revocations` decision atomically in the hash-chained `events` table
//! (`agentsandbox:audit:v1\0`) alongside indexed projections validated by
//! `Store::validate_schema`.

use super::*;
use crate::guard_v1::wire::{GuardRevocationRequestV1, ReasonEntryV1_1, WireGuardDecision};

pub(crate) const PREFIX: &str = "control.guard_v1.";
pub(crate) const GENESIS_KIND: &str = "control.guard_v1.genesis";
pub(crate) const EVALUATE_KIND: &str = "control.guard_v1.evaluate";
pub(crate) const REVOCATION_KIND: &str = "control.guard_v1.revocation";

#[cfg(test)]
mod tests;
pub(crate) const SUBJECT_REVOKED_MESSAGE: &str = "Le sujet de cette action est révoqué.";

pub(crate) const SCHEMA: [(&str, &str, &str); 5] = [
    (
        "table",
        "guard_v1_meta",
        "CREATE TABLE guard_v1_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1),genesis_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),genesis_hash TEXT NOT NULL,schema_version INTEGER NOT NULL CHECK(schema_version=1))",
    ),
    (
        "table",
        "guard_v1_evaluations",
        "CREATE TABLE guard_v1_evaluations(request_id TEXT PRIMARY KEY NOT NULL,evaluation_id TEXT NOT NULL UNIQUE,action_id TEXT NOT NULL,request_hash TEXT NOT NULL,decision TEXT NOT NULL CHECK(decision IN ('allow','deny','require_approval')),reason_code TEXT NOT NULL,reason_message TEXT NOT NULL,policy_version TEXT NOT NULL,expires_at_ms INTEGER,response_json TEXT NOT NULL,intent_digest TEXT NOT NULL,target_scope TEXT NOT NULL,audit_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),audit_hash TEXT NOT NULL,observed_at_ms INTEGER NOT NULL)",
    ),
    (
        "table",
        "guard_v1_revocations",
        "CREATE TABLE guard_v1_revocations(revocation_id TEXT PRIMARY KEY NOT NULL,request_id TEXT NOT NULL UNIQUE,remote_ref TEXT NOT NULL UNIQUE,request_hash TEXT NOT NULL,subject_kind TEXT NOT NULL,subject_key TEXT NOT NULL,scope TEXT NOT NULL CHECK(scope IN ('global','project')),project_id TEXT,reason TEXT NOT NULL,revision INTEGER NOT NULL,actor_id TEXT NOT NULL,revoked_at_ms INTEGER NOT NULL,audit_seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),audit_hash TEXT NOT NULL)",
    ),
    (
        "index",
        "guard_v1_evaluations_action",
        "CREATE INDEX guard_v1_evaluations_action ON guard_v1_evaluations(action_id,audit_seq)",
    ),
    (
        "index",
        "guard_v1_revocations_subject",
        "CREATE INDEX guard_v1_revocations_subject ON guard_v1_revocations(subject_key,scope,project_id)",
    ),
];

pub(crate) const AUTO_INDEX_COUNTS: [(&str, u32); 3] = [
    ("guard_v1_meta", 1),
    ("guard_v1_evaluations", 3),
    ("guard_v1_revocations", 4),
];

pub(crate) fn enabled(db: &Connection) -> anyhow::Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE kind=?1)",
        [GENESIS_KIND],
        |row| row.get(0),
    )?)
}

pub(crate) fn validate_capability(db: &Connection, version: i64) -> anyhow::Result<()> {
    if !enabled(db)? {
        return Ok(());
    }
    anyhow::ensure!(
        version >= 2,
        "guard_v1 audit capability requires schema version >= 2"
    );
    let (genesis_seq, genesis_hash): (i64, String) = db.query_row(
        "SELECT genesis_seq,genesis_hash FROM guard_v1_meta WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let (event_kind, event_hash): (String, String) = db.query_row(
        "SELECT kind,hash FROM events WHERE seq=?1",
        [genesis_seq],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    anyhow::ensure!(
        event_kind == GENESIS_KIND && event_hash == genesis_hash,
        "guard_v1_meta genesis mismatch"
    );
    let eval_events: i64 = db.query_row(
        "SELECT COUNT(*) FROM events WHERE kind=?1",
        [EVALUATE_KIND],
        |row| row.get(0),
    )?;
    let eval_rows: i64 = db.query_row("SELECT COUNT(*) FROM guard_v1_evaluations", [], |row| {
        row.get(0)
    })?;
    anyhow::ensure!(
        eval_events == eval_rows,
        "guard_v1_evaluations row count mismatch"
    );
    let rev_events: i64 = db.query_row(
        "SELECT COUNT(*) FROM events WHERE kind=?1",
        [REVOCATION_KIND],
        |row| row.get(0),
    )?;
    let rev_rows: i64 = db.query_row("SELECT COUNT(*) FROM guard_v1_revocations", [], |row| {
        row.get(0)
    })?;
    anyhow::ensure!(
        rev_events == rev_rows,
        "guard_v1_revocations row count mismatch"
    );
    Ok(())
}

pub(crate) fn validate_replay_event(db: &Connection, stored: &StoredEvent) -> anyhow::Result<()> {
    anyhow::ensure!(
        stored.event.source == "ai-guard-gateway"
            && stored.event.provenance == "observed"
            && stored.event.coverage == "native",
        "invalid GuardPort event provenance"
    );
    match stored.event.kind.as_str() {
        GENESIS_KIND => {
            let (seq, version, tenant): (i64, i64, String) = db.query_row(
                "SELECT m.genesis_seq,m.schema_version,t.tenant_id FROM guard_v1_meta m
                 JOIN tenant_binding t ON t.singleton=m.singleton WHERE m.singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            anyhow::ensure!(
                seq == stored.seq
                    && stored.event.data
                        == json!({
                            "schema_version": version,
                            "protocol": crate::guard_v1::GUARD_PORT_PROTOCOL_VERSION,
                            "tenant_id": tenant,
                        }),
                "duplicate or mismatched guard_v1 genesis"
            );
            Ok(())
        }
        EVALUATE_KIND => {
            let row = db.query_row(
                &format!("{EVAL_SELECT} WHERE audit_seq=?1 AND audit_hash=?2"),
                params![stored.seq, stored.hash],
                read_eval_row,
            )?;
            let mut projection = json!({
                "request_id": row.request_id,
                "evaluation_id": row.evaluation_id,
                "action_id": row.action_id,
                "request_hash": row.request_hash,
                "decision": row.decision.as_str(),
                "reason_code": row.reason_code,
                "reason_message": row.reason_message,
                "policy_version": row.policy_version,
                "expires_at_ms": row.expires_at_ms,
                "intent_digest": row.intent_digest,
                "target_scope": row.target_scope,
                "observed_at_ms": row.observed_at_ms,
            });
            if stored.event.data.get("response_sha256").is_some() {
                projection["response_sha256"] =
                    json!(hex::encode(Sha256::digest(row.response_json.as_bytes())));
            }
            if let Some(binding) = row.approval_context_hash.as_deref() {
                anyhow::ensure!(
                    row.decision == WireGuardDecision::RequireApproval
                        && binding
                            .strip_prefix("sha256:")
                            .is_some_and(|digest| crate::control::hash(digest).is_ok()),
                    "invalid GuardPort approval context commitment"
                );
                projection["approval_context_hash"] = json!(binding);
            }
            anyhow::ensure!(
                stored.event.data == projection,
                "guard_v1 evaluation projection differs from its event"
            );
            Ok(())
        }
        REVOCATION_KIND => {
            let row = db.query_row(
                &format!("{REV_SELECT} WHERE audit_seq=?1 AND audit_hash=?2"),
                params![stored.seq, stored.hash],
                read_revocation_row,
            )?;
            let projection = json!({
                "request_id": row.request_id,
                "revocation_id": row.revocation_id,
                "remote_ref": row.remote_ref,
                "request_hash": row.request_hash,
                "subject_kind": row.subject_kind,
                "subject_key": row.subject_key,
                "scope": row.scope,
                "project_id": row.project_id,
                "reason": row.reason,
                "revision": row.revision,
                "actor_id": row.actor_id,
                "revoked_at_ms": row.revoked_at_ms,
            });
            anyhow::ensure!(
                stored.event.data == projection,
                "guard_v1 revocation projection differs from its event"
            );
            Ok(())
        }
        _ => anyhow::bail!("unknown control.guard_v1 event kind"),
    }
}

/// Stored evaluation row returned for idempotency replay, Phase 2 approval lookup, and audit reads.
#[derive(Clone, Debug)]
pub struct StoredGuardEvaluation {
    pub request_id: String,
    pub evaluation_id: String,
    pub action_id: String,
    pub request_hash: String,
    pub decision: WireGuardDecision,
    pub reason_code: String,
    pub reason_message: String,
    pub policy_version: String,
    pub expires_at_ms: Option<i64>,
    pub response_json: String,
    pub intent_digest: String,
    pub target_scope: String,
    pub audit_seq: i64,
    pub audit_hash: String,
    pub observed_at_ms: i64,
    pub approval_context_hash: Option<String>,
}

/// Stored revocation row returned for durable enforcement, idempotency replay, and GET lookups.
#[derive(Clone, Debug)]
pub struct StoredGuardRevocation {
    pub revocation_id: String,
    pub request_id: String,
    pub remote_ref: String,
    pub request_hash: String,
    pub subject_kind: String,
    pub subject_key: String,
    pub scope: String,
    pub project_id: Option<String>,
    pub reason: String,
    pub revision: u64,
    pub actor_id: String,
    pub revoked_at_ms: i64,
    pub audit_seq: i64,
    pub audit_hash: String,
}

/// Result of checking idempotency before or during persistence.
#[derive(Clone, Debug)]
pub enum GuardIdempotencyCheck<T> {
    New,
    Replay(T),
    Conflict {
        existing_request_hash: String,
        audit_ref: String,
    },
}

pub(crate) struct GuardEvaluationSnapshot {
    pub idempotency: GuardIdempotencyCheck<StoredGuardEvaluation>,
    pub revocation: Option<StoredGuardRevocation>,
}

/// Audit reference lookup result for `GET /v1/audit/{audit_ref}`.
#[derive(Clone, Debug)]
pub enum GuardAuditLookup {
    NotFound,
    Ambiguous,
    IntegrityError,
    Evaluate(StoredGuardEvaluation),
    Revocation(StoredGuardRevocation),
}

pub struct NewGuardEvaluation<'a> {
    pub request_id: &'a str,
    pub evaluation_id: &'a str,
    pub action_id: &'a str,
    pub request_hash: &'a str,
    pub decision: WireGuardDecision,
    pub reason_code: &'a str,
    pub reason_message: &'a str,
    pub policy_version: &'a str,
    pub expires_at_ms: Option<i64>,
    pub reasons: Vec<ReasonEntryV1_1>,
    pub subject_keys: &'a [String],
    pub approval_context_hash: Option<&'a str>,
    pub intent_digest: &'a str,
    pub target_scope: &'a str,
    pub project_id: Option<&'a str>,
    pub agent_id: Option<&'a str>,
    pub observed_at_ms: i64,
}

// Projections contain the same values the audit commits. Refuse an admission
// whose redacted event could no longer corroborate its projected fields.
fn prepare_guard_event(redactor: &Redactor, event: Event) -> anyhow::Result<(Event, String)> {
    let original = serde_json::to_value(&event)?;
    let (event, payload) = event_codec::prepare_event(redactor, event)?;
    anyhow::ensure!(
        serde_json::to_value(&event)? == original,
        "GuardPort event requires redaction"
    );
    Ok((event, payload))
}

fn ensure_guard_v1_initialized(store: &Store, tx: &Transaction<'_>) -> anyhow::Result<()> {
    if enabled(tx)? {
        return Ok(());
    }
    let mut genesis = Event::new(GENESIS_KIND);
    genesis.source = "ai-guard-gateway".into();
    genesis.provenance = "observed".into();
    genesis.coverage = "native".into();
    genesis.data = json!({
        "schema_version": 1,
        "protocol": crate::guard_v1::GUARD_PORT_PROTOCOL_VERSION,
        "tenant_id": store.tenant_id(),
    });
    let (event, payload) = prepare_guard_event(&store.redactor, genesis)?;
    let stored = store.append_in_transaction(tx, event, payload)?;
    for (_, _, ddl) in SCHEMA {
        tx.execute_batch(ddl)?;
    }
    tx.execute(
        "INSERT INTO guard_v1_meta(singleton,genesis_seq,genesis_hash,schema_version) VALUES(1,?1,?2,1)",
        params![stored.seq, stored.hash],
    )?;
    Ok(())
}

fn read_eval_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredGuardEvaluation> {
    let dec_str: String = row.get(4)?;
    let decision = WireGuardDecision::from_str_checked(&dec_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid guard_v1 decision",
            )),
        )
    })?;
    Ok(StoredGuardEvaluation {
        request_id: row.get(0)?,
        evaluation_id: row.get(1)?,
        action_id: row.get(2)?,
        request_hash: row.get(3)?,
        decision,
        reason_code: row.get(5)?,
        reason_message: row.get(6)?,
        policy_version: row.get(7)?,
        expires_at_ms: row.get(8)?,
        response_json: row.get(9)?,
        intent_digest: row.get(10)?,
        target_scope: row.get(11)?,
        audit_seq: row.get(12)?,
        audit_hash: row.get(13)?,
        observed_at_ms: row.get(14)?,
        approval_context_hash: row.get(15)?,
    })
}

fn read_revocation_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredGuardRevocation> {
    let rev_i64: i64 = row.get(9)?;
    let revision = u64::try_from(rev_i64).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Integer,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "negative revocation revision",
            )),
        )
    })?;
    Ok(StoredGuardRevocation {
        revocation_id: row.get(0)?,
        request_id: row.get(1)?,
        remote_ref: row.get(2)?,
        request_hash: row.get(3)?,
        subject_kind: row.get(4)?,
        subject_key: row.get(5)?,
        scope: row.get(6)?,
        project_id: row.get(7)?,
        reason: row.get(8)?,
        revision,
        actor_id: row.get(10)?,
        revoked_at_ms: row.get(11)?,
        audit_seq: row.get(12)?,
        audit_hash: row.get(13)?,
    })
}

// Earlier receipts committed the primary reason but not the detailed response.
// Present only the committed fields when reading those historical evaluations.
const EVAL_SELECT: &str = "SELECT request_id,evaluation_id,action_id,request_hash,decision,
    reason_code,reason_message,policy_version,expires_at_ms,
    CASE WHEN (SELECT json_type(payload,'$.data.response_sha256') FROM events
               WHERE seq=guard_v1_evaluations.audit_seq) IS NULL THEN '' ELSE response_json END,
    intent_digest,target_scope,audit_seq,audit_hash,observed_at_ms,
    (SELECT json_extract(payload,'$.data.approval_context_hash') FROM events
      WHERE seq=guard_v1_evaluations.audit_seq) FROM guard_v1_evaluations";
const REV_SELECT: &str = "SELECT revocation_id,request_id,remote_ref,request_hash,subject_kind,subject_key,scope,project_id,reason,revision,actor_id,revoked_at_ms,audit_seq,audit_hash FROM guard_v1_revocations";

fn request_receipts(db: &Connection, request_id: &str) -> anyhow::Result<Vec<(i64, String)>> {
    let mut statement = db.prepare(
        "SELECT audit_seq,request_hash FROM guard_v1_evaluations WHERE request_id=?1
         UNION ALL SELECT audit_seq,request_hash FROM guard_v1_revocations WHERE request_id=?1",
    )?;
    Ok(statement
        .query_map([request_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

fn request_conflict<T>(
    db: &Connection,
    tenant_id: &str,
    request_id: &str,
    request_hash: &str,
) -> anyhow::Result<Option<GuardIdempotencyCheck<T>>> {
    Ok(request_receipts(db, request_id)?
        .into_iter()
        .find(|(_, hash)| hash != request_hash)
        .map(|(seq, hash)| GuardIdempotencyCheck::Conflict {
            existing_request_hash: hash,
            audit_ref: format!("audit:{tenant_id}:seq:{seq}"),
        }))
}

fn lookup_eval_idempotency_tx(
    db: &Connection,
    tenant_id: &str,
    request_id: &str,
    evaluation_id: &str,
    request_hash: &str,
) -> anyhow::Result<GuardIdempotencyCheck<StoredGuardEvaluation>> {
    if !enabled(db)? {
        return Ok(GuardIdempotencyCheck::New);
    }
    if let Some(conflict) = request_conflict(db, tenant_id, request_id, request_hash)? {
        return Ok(conflict);
    }
    if let Some(existing) = db
        .query_row(
            &format!("{EVAL_SELECT} WHERE evaluation_id=?1"),
            [evaluation_id],
            read_eval_row,
        )
        .optional()?
    {
        if existing.request_hash == request_hash {
            return Ok(GuardIdempotencyCheck::Replay(existing));
        }
        return Ok(GuardIdempotencyCheck::Conflict {
            existing_request_hash: existing.request_hash,
            audit_ref: format!("audit:{tenant_id}:seq:{}", existing.audit_seq),
        });
    }
    Ok(GuardIdempotencyCheck::New)
}

fn active_revocation(
    db: &Connection,
    keys: &[String],
    project_id: Option<&str>,
) -> anyhow::Result<Option<StoredGuardRevocation>> {
    if !enabled(db)? {
        return Ok(None);
    }
    let query = format!(
        "{REV_SELECT} WHERE subject_key=?1 AND (scope='global' OR (scope='project' AND project_id=?2)) ORDER BY audit_seq DESC LIMIT 1"
    );
    let mut statement = db.prepare(&query)?;
    for key in keys {
        if let Some(revocation) = statement
            .query_row(params![key, project_id], read_revocation_row)
            .optional()?
        {
            return Ok(Some(revocation));
        }
    }
    Ok(None)
}

// The general event correlation field accepts 256 bytes. The exact wire ID
// remains in the Guard event data and in its indexed receipt.
fn event_correlation(wire_id: &str) -> String {
    const PREFIX: &str = "guard-sha256:";
    if wire_id.len() <= 256 && !wire_id.starts_with(PREFIX) {
        return wire_id.to_owned();
    }
    format!(
        "{PREFIX}{}",
        hex::encode(Sha256::digest(wire_id.as_bytes()))
    )
}

impl Store {
    fn begin_guard_tx<'a>(
        &'a self,
        db: &'a mut Connection,
        access: Option<&'a HumanSourceAccess<'a>>,
    ) -> anyhow::Result<CheckedTransaction<'a>> {
        match access {
            Some(a) => self.begin_checked_scoped(db, a, StoreOperationClass::Business),
            None => self.begin_checked(db),
        }
    }

    /// Read the receipt and its current revocation status from the same snapshot.
    pub(crate) fn guard_v1_check_evaluation_idempotency(
        &self,
        access: Option<&HumanSourceAccess<'_>>,
        request_id: &str,
        evaluation_id: &str,
        request_hash: &str,
        subject_keys: &[String],
        project_id: Option<&str>,
    ) -> anyhow::Result<GuardEvaluationSnapshot> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_guard_tx(&mut db, access)?;
        let idempotency = lookup_eval_idempotency_tx(
            &tx,
            self.tenant_id(),
            request_id,
            evaluation_id,
            request_hash,
        )?;
        let revocation = active_revocation(&tx, subject_keys, project_id)?;
        tx.rollback()?;
        Ok(GuardEvaluationSnapshot {
            idempotency,
            revocation,
        })
    }

    /// Look up a prior Phase 1 `require_approval` evaluation by `evaluation_id`.
    pub(crate) fn guard_v1_get_evaluation(
        &self,
        access: Option<&HumanSourceAccess<'_>>,
        evaluation_id: &str,
    ) -> anyhow::Result<Option<StoredGuardEvaluation>> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_guard_tx(&mut db, access)?;
        let res = if enabled(&tx)? {
            tx.query_row(
                &format!("{EVAL_SELECT} WHERE evaluation_id=?1"),
                [evaluation_id],
                read_eval_row,
            )
            .optional()?
        } else {
            None
        };
        tx.rollback()?;
        Ok(res)
    }

    /// Atomically commit a GuardPort v1 evaluation into the hash-chained `events` log
    /// and `guard_v1_evaluations` projection in one checked transaction.
    pub(crate) fn guard_v1_record_evaluation(
        &self,
        access: Option<&HumanSourceAccess<'_>>,
        mut new_eval: NewGuardEvaluation<'_>,
        serialize_response: impl FnOnce(&NewGuardEvaluation<'_>) -> serde_json::Result<String>,
        validate_allow: impl FnOnce() -> anyhow::Result<()>,
    ) -> anyhow::Result<GuardEvaluationSnapshot> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_guard_tx(&mut db, access)?;
        let revocation = active_revocation(&tx, new_eval.subject_keys, new_eval.project_id)?;
        match lookup_eval_idempotency_tx(
            &tx,
            self.tenant_id(),
            new_eval.request_id,
            new_eval.evaluation_id,
            new_eval.request_hash,
        )? {
            GuardIdempotencyCheck::New => {}
            other => {
                tx.rollback()?;
                return Ok(GuardEvaluationSnapshot {
                    idempotency: other,
                    revocation,
                });
            }
        }
        // The immediate transaction orders a revocation committed during policy/Jev
        // evaluation before this decision, including phase-two approvals.
        if revocation.is_some() && new_eval.reason_code != "SUBJECT_REVOKED" {
            new_eval.decision = WireGuardDecision::Deny;
            new_eval.reason_code = "SUBJECT_REVOKED";
            new_eval.reason_message = SUBJECT_REVOKED_MESSAGE;
            new_eval.expires_at_ms = None;
            new_eval.approval_context_hash = None;
            new_eval.reasons = vec![ReasonEntryV1_1 {
                code: new_eval.reason_code.to_owned(),
                message: new_eval.reason_message.to_owned(),
                source: "revocation".to_owned(),
            }];
        }
        let response_json = serialize_response(&new_eval)?;
        let response: Value = serde_json::from_str(&response_json)?;
        anyhow::ensure!(
            self.redactor.value_unclipped(&response) == response,
            "GuardPort response requires redaction"
        );
        ensure_guard_v1_initialized(self, &tx)?;

        let mut event = Event::new(EVALUATE_KIND);
        event.source = "ai-guard-gateway".into();
        event.provenance = "observed".into();
        event.coverage = "native".into();
        event.correlation_id = Some(event_correlation(new_eval.evaluation_id));
        event.project_id = new_eval.project_id.map(str::to_owned);
        event.agent_id = new_eval.agent_id.map(str::to_owned);
        event.decision = Some(Decision {
            outcome: match new_eval.decision {
                WireGuardDecision::Allow => Outcome::Allow,
                WireGuardDecision::Deny => Outcome::Deny,
                WireGuardDecision::RequireApproval => Outcome::Review,
            },
            engine: "guard_v1".into(),
            rule: format!("guard_v1:rev:{}", new_eval.policy_version),
            reason: new_eval.reason_code.to_owned(),
        });
        event.data = json!({
            "request_id": new_eval.request_id,
            "evaluation_id": new_eval.evaluation_id,
            "action_id": new_eval.action_id,
            "request_hash": new_eval.request_hash,
            "decision": new_eval.decision.as_str(),
            "reason_code": new_eval.reason_code,
            "reason_message": new_eval.reason_message,
            "policy_version": new_eval.policy_version,
            "expires_at_ms": new_eval.expires_at_ms,
            "intent_digest": new_eval.intent_digest,
            "target_scope": new_eval.target_scope,
            "observed_at_ms": new_eval.observed_at_ms,
            "response_sha256": hex::encode(Sha256::digest(response_json.as_bytes())),
        });
        if let Some(binding) = new_eval.approval_context_hash {
            event.data["approval_context_hash"] = json!(binding);
        }
        let (event, payload) = prepare_guard_event(&self.redactor, event)?;
        let stored = self.append_in_transaction(&tx, event, payload)?;

        tx.execute(
            "INSERT INTO guard_v1_evaluations(request_id,evaluation_id,action_id,request_hash,decision,reason_code,reason_message,policy_version,expires_at_ms,response_json,intent_digest,target_scope,audit_seq,audit_hash,observed_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            params![
                new_eval.request_id,
                new_eval.evaluation_id,
                new_eval.action_id,
                new_eval.request_hash,
                new_eval.decision.as_str(),
                new_eval.reason_code,
                new_eval.reason_message,
                new_eval.policy_version,
                new_eval.expires_at_ms,
                response_json,
                new_eval.intent_digest,
                new_eval.target_scope,
                stored.seq,
                stored.hash,
                new_eval.observed_at_ms,
            ],
        )?;
        let row = StoredGuardEvaluation {
            request_id: new_eval.request_id.to_owned(),
            evaluation_id: new_eval.evaluation_id.to_owned(),
            action_id: new_eval.action_id.to_owned(),
            request_hash: new_eval.request_hash.to_owned(),
            decision: new_eval.decision,
            reason_code: new_eval.reason_code.to_owned(),
            reason_message: new_eval.reason_message.to_owned(),
            policy_version: new_eval.policy_version.to_owned(),
            expires_at_ms: new_eval.expires_at_ms,
            response_json,
            intent_digest: new_eval.intent_digest.to_owned(),
            target_scope: new_eval.target_scope.to_owned(),
            audit_seq: stored.seq,
            audit_hash: stored.hash,
            observed_at_ms: new_eval.observed_at_ms,
            approval_context_hash: new_eval.approval_context_hash.map(str::to_owned),
        };
        self.commit_checked_guarded(tx, |_| {
            if new_eval.decision == WireGuardDecision::Allow {
                validate_allow()?;
            }
            Ok(())
        })?;
        Ok(GuardEvaluationSnapshot {
            idempotency: GuardIdempotencyCheck::Replay(row),
            revocation,
        })
    }

    /// Atomically commit a durable GuardPort v1 subject revocation before returning 200 OK.
    pub(crate) fn guard_v1_record_revocation(
        &self,
        access: Option<&HumanSourceAccess<'_>>,
        req: &GuardRevocationRequestV1,
        request_hash: &str,
        revoked_at_ms: i64,
    ) -> anyhow::Result<GuardIdempotencyCheck<StoredGuardRevocation>> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_guard_tx(&mut db, access)?;
        if enabled(&tx)? {
            if let Some(conflict) =
                request_conflict(&tx, self.tenant_id(), &req.request_id, request_hash)?
            {
                tx.rollback()?;
                return Ok(conflict);
            }
            if let Some(existing) = tx
                .query_row(
                    &format!("{REV_SELECT} WHERE revocation_id=?1"),
                    [&req.revocation_id],
                    read_revocation_row,
                )
                .optional()?
            {
                tx.rollback()?;
                if existing.request_hash == request_hash {
                    return Ok(GuardIdempotencyCheck::Replay(existing));
                }
                return Ok(GuardIdempotencyCheck::Conflict {
                    existing_request_hash: existing.request_hash,
                    audit_ref: format!("audit:{}:seq:{}", self.tenant_id(), existing.audit_seq),
                });
            }
        }
        ensure_guard_v1_initialized(self, &tx)?;

        let remote_ref =
            crate::guard_v1::wire::bounded_revocation_ref(format!("aig-rev-{}", req.revocation_id));
        let mut event = Event::new(REVOCATION_KIND);
        event.source = "ai-guard-gateway".into();
        event.provenance = "observed".into();
        event.coverage = "native".into();
        event.correlation_id = Some(event_correlation(&req.revocation_id));
        event.project_id = req.project_id.clone();
        event.data = json!({
            "request_id": req.request_id,
            "revocation_id": req.revocation_id,
            "remote_ref": remote_ref,
            "request_hash": request_hash,
            "subject_kind": req.subject_kind,
            "subject_key": req.subject_key,
            "scope": req.scope,
            "project_id": req.project_id,
            "reason": req.reason,
            "revision": req.revision,
            "actor_id": req.actor_id,
            "revoked_at_ms": revoked_at_ms,
        });
        let (event, payload) = prepare_guard_event(&self.redactor, event)?;
        let stored = self.append_in_transaction(&tx, event, payload)?;
        let revision_i64 = i64::try_from(req.revision)
            .context("revocation revision exceeds SQLite integer range")?;
        tx.execute(
            "INSERT INTO guard_v1_revocations(revocation_id,request_id,remote_ref,request_hash,subject_kind,subject_key,scope,project_id,reason,revision,actor_id,revoked_at_ms,audit_seq,audit_hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                req.revocation_id,
                req.request_id,
                remote_ref,
                request_hash,
                req.subject_kind,
                req.subject_key,
                req.scope,
                req.project_id,
                req.reason,
                revision_i64,
                req.actor_id,
                revoked_at_ms,
                stored.seq,
                stored.hash,
            ],
        )?;
        let record = StoredGuardRevocation {
            revocation_id: req.revocation_id.clone(),
            request_id: req.request_id.clone(),
            remote_ref,
            request_hash: request_hash.to_owned(),
            subject_kind: req.subject_kind.clone(),
            subject_key: req.subject_key.clone(),
            scope: req.scope.clone(),
            project_id: req.project_id.clone(),
            reason: req.reason.clone(),
            revision: req.revision,
            actor_id: req.actor_id.clone(),
            revoked_at_ms,
            audit_seq: stored.seq,
            audit_hash: stored.hash,
        };
        self.commit_checked(tx)?;
        Ok(GuardIdempotencyCheck::Replay(record))
    }

    pub(crate) fn guard_v1_get_revocation(
        &self,
        access: Option<&HumanSourceAccess<'_>>,
        revocation_id: &str,
    ) -> anyhow::Result<Option<StoredGuardRevocation>> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_guard_tx(&mut db, access)?;
        let res = if enabled(&tx)? {
            tx.query_row(
                &format!("{REV_SELECT} WHERE revocation_id=?1"),
                [revocation_id],
                read_revocation_row,
            )
            .optional()?
        } else {
            None
        };
        tx.rollback()?;
        Ok(res)
    }

    pub(crate) fn guard_v1_active_revocations_count(
        &self,
        access: Option<&HumanSourceAccess<'_>>,
    ) -> anyhow::Result<u64> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = self.begin_guard_tx(&mut db, access)?;
        let count: i64 = if enabled(&tx)? {
            tx.query_row("SELECT COUNT(*) FROM guard_v1_revocations", [], |row| {
                row.get(0)
            })?
        } else {
            0
        };
        tx.rollback()?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Resolve `GET /v1/audit/{audit_ref}` with SQLite chain integrity verification.
    /// Supports `audit:<tenant>:seq:<n>`, `eval:<uuid>`, `req:<uuid>`, and `rev:<uuid>`.
    pub(crate) fn guard_v1_get_audit_reference(
        &self,
        access: Option<&HumanSourceAccess<'_>>,
        audit_ref: &str,
    ) -> anyhow::Result<GuardAuditLookup> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
        let tx = match self.begin_guard_tx(&mut db, access) {
            Ok(tx) => tx,
            Err(error) if self.permanently_healthy() => return Err(error),
            Err(_) => return Ok(GuardAuditLookup::IntegrityError),
        };
        // The chain verifier includes the full SQLite integrity check on this snapshot.
        if !Self::check_integrity(&tx)?.valid {
            let _ = tx.rollback();
            return Ok(GuardAuditLookup::IntegrityError);
        }
        if !enabled(&tx)? {
            tx.rollback()?;
            return Ok(GuardAuditLookup::NotFound);
        }

        let tenant_prefix = format!("audit:{}:seq:", self.tenant_id());
        let found = if let Some(seq_str) = audit_ref.strip_prefix(&tenant_prefix) {
            if let Ok(seq) = seq_str.parse::<i64>() {
                if let Some(ev) = tx
                    .query_row(
                        &format!("{EVAL_SELECT} WHERE audit_seq=?1"),
                        [seq],
                        read_eval_row,
                    )
                    .optional()?
                {
                    GuardAuditLookup::Evaluate(ev)
                } else if let Some(rev) = tx
                    .query_row(
                        &format!("{REV_SELECT} WHERE audit_seq=?1"),
                        [seq],
                        read_revocation_row,
                    )
                    .optional()?
                {
                    GuardAuditLookup::Revocation(rev)
                } else {
                    GuardAuditLookup::NotFound
                }
            } else {
                GuardAuditLookup::NotFound
            }
        } else if let Some(eval_id) = audit_ref.strip_prefix("eval:") {
            tx.query_row(
                &format!("{EVAL_SELECT} WHERE evaluation_id=?1"),
                [eval_id],
                read_eval_row,
            )
            .optional()?
            .map_or(GuardAuditLookup::NotFound, GuardAuditLookup::Evaluate)
        } else if let Some(req_id) = audit_ref.strip_prefix("req:") {
            // Older stores may contain the same canonical ID in both tables.
            if request_receipts(&tx, req_id)?.len() > 1 {
                GuardAuditLookup::Ambiguous
            } else if let Some(ev) = tx
                .query_row(
                    &format!("{EVAL_SELECT} WHERE request_id=?1"),
                    [req_id],
                    read_eval_row,
                )
                .optional()?
            {
                GuardAuditLookup::Evaluate(ev)
            } else if let Some(rev) = tx
                .query_row(
                    &format!("{REV_SELECT} WHERE request_id=?1"),
                    [req_id],
                    read_revocation_row,
                )
                .optional()?
            {
                GuardAuditLookup::Revocation(rev)
            } else {
                GuardAuditLookup::NotFound
            }
        } else if let Some(rev_id) = audit_ref.strip_prefix("rev:") {
            tx.query_row(
                &format!("{REV_SELECT} WHERE revocation_id=?1"),
                [rev_id],
                read_revocation_row,
            )
            .optional()?
            .map_or(GuardAuditLookup::NotFound, GuardAuditLookup::Revocation)
        } else {
            GuardAuditLookup::NotFound
        };

        tx.rollback()?;
        Ok(found)
    }

    /// Check both SQLite integrity and hash-chain validity for `GET /v1/health`.
    pub(crate) fn guard_v1_health_check(&self, access: Option<&HumanSourceAccess<'_>>) -> bool {
        if !self.healthy() {
            return false;
        }
        let Ok(mut db) = self.db.lock() else {
            return false;
        };
        let Ok(tx) = self.begin_guard_tx(&mut db, access) else {
            return false;
        };
        let ok = Self::check_integrity(&tx).is_ok_and(|integrity| integrity.valid);
        let _ = tx.rollback();
        ok
    }
}
