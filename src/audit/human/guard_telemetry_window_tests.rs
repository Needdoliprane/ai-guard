//! FIAB-743: GuardPort telemetry verdicts, latency summary, and histogram buckets must evaluate
//! the exact same half-open time window `[window_start, evaluated_at)` using ceiling-millisecond
//! bounds applied BEFORE `LIMIT MAX_TELEMETRY_EVALUATIONS`.
//!
//! Exercises the real `Store::modern_guard_telemetry_at` and `Store::modern_guard_telemetry`
//! queries on a real on-disk native SQLite Store16, including cold reopen verification.

use super::*;
use crate::{
    audit::{
        AuditCapacityPolicyV1, HumanSourceAccess, StoreOperationClass, WorkloadAuditPolicyV1,
        fresh_tenant::FreshTenantProfile,
        guard_v1::{EVALUATE_KIND, NewGuardEvaluation},
        human::trends::TrendWindow,
    },
    control_fs::Directory,
    human_authority::{
        HumanAuthorityClosureV1, HumanConfigurationFileKindV1, HumanSourcesConfigurationV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest},
    },
    identity::{ContextModeV1, HumanCapabilityV1, authorize_context},
    model::{Decision, Event, Outcome},
    operations::{
        FreshOwnedSqliteInstallation, InitialOwnedOperator,
        initialize_fresh_owned_sqlite_with_profile,
    },
    redaction::Redactor,
};
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::PermissionsExt,
};
use uuid::Uuid;

const TENANT_ID: &str = "tenant-fiab743";
const MAX_EVENTS: u64 = 20_000;

struct TelemetryFixture {
    _temp: tempfile::TempDir,
    init: FreshOwnedSqliteInstallation,
    redactor: Redactor,
    operator_digest: [u8; 32],
}

impl TelemetryFixture {
    fn create() -> anyhow::Result<Self> {
        let temp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)?;
        let install_dir = temp.path().join("install");
        let init = initialize_fresh_owned_sqlite_with_profile(
            &install_dir,
            TENANT_ID,
            MAX_EVENTS,
            FreshTenantProfile::Store16(crate::control::egress_flow::Source16EgressLimitsV1 {
                max_open_flows: 1,
                max_retained_flows: 2,
            }),
            Some(InitialOwnedOperator {
                name: "FIAB743 Admin",
                organization: "org-fiab743",
                capabilities: BTreeSet::from([
                    HumanCapabilityV1::ReadMetadata,
                    HumanCapabilityV1::ReadTenantMetadata,
                ]),
            }),
            |registry, _rev| Ok(registry.digest().to_owned()),
        )?;
        let token = std::fs::read_to_string(
            &init
                .initial_operator
                .as_ref()
                .expect("operator credential")
                .credential_file,
        )?;
        let digest: [u8; 32] = Sha256::digest(token.trim().as_bytes()).into();
        Ok(Self {
            _temp: temp,
            init,
            redactor: Redactor::new(Vec::new()),
            operator_digest: digest,
        })
    }

    fn open(&self) -> anyhow::Result<(HumanOwnedStartupBundle, Uuid, AuthorizedScopeV1)> {
        let m_dir = Directory::open_existing(self.init.manifest.parent().unwrap())?;
        let r_dir = Directory::open_existing(self.init.registry.parent().unwrap())?;
        let manifest = m_dir.read_private_file(
            self.init.manifest.file_name().unwrap().to_str().unwrap(),
            262_144,
        )?;
        let closure: HumanAuthorityClosureV1 = serde_json::from_slice(manifest.bytes())?;
        let registry = r_dir.read_private_file(
            self.init.registry.file_name().unwrap().to_str().unwrap(),
            262_144,
        )?;
        let capacity = AuditCapacityPolicyV1::resolved(MAX_EVENTS);
        let limits_cfg = crate::control::egress_flow::Source16EgressLimitsV1 {
            max_open_flows: 1,
            max_retained_flows: 2,
        };
        let mut opts = BTreeMap::new();
        let mut limits = BTreeMap::new();
        for desc in &closure.sources {
            opts.insert(
                desc.source_id,
                HumanOwnedSourceOptions::TenantStore {
                    redactor: self.redactor.clone(),
                    max_events: MAX_EVENTS,
                    capacity: capacity.clone(),
                    workload: WorkloadAuditPolicyV1::resolved(MAX_EVENTS, &capacity),
                    retention: Default::default(),
                },
            );
            limits.insert(desc.source_id, limits_cfg);
        }
        let bundle = HumanOwnedStartupBundle::open_native_sqlite_with_limits(
            HumanOwnedStartupRequest {
                manifest,
                configuration: HumanSourcesConfigurationV1::new(
                    closure.sources.clone(),
                    closure.configuration.clone(),
                    vec![(HumanConfigurationFileKindV1::ControlConfiguration, registry)],
                )?,
                sources: opts,
            },
            &limits,
        )?;
        let source_id = closure.sources[0].source_id;
        let store = &bundle.stores[&source_id];
        let token = bundle.owner.source_token(source_id)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        let verified = store
            .authenticate_local_digest_scoped(&access, &self.operator_digest)?
            .expect("initial operator credential must authenticate");
        let profile = store.human_profile_scoped(&access, &verified.principal, &self.redactor)?;
        let membership = &profile.memberships[0];
        let scope = authorize_context(
            &verified.principal,
            membership,
            ContextModeV1::Administration,
            membership.revision,
        )?
        .at_authorization_revision(profile.authorization_revision.expect("auth revision"));
        drop(epoch);
        Ok((bundle, source_id, scope))
    }

    fn record_eval(
        bundle: &HumanOwnedStartupBundle,
        source_id: Uuid,
        tag: &str,
        decision: WireGuardDecision,
        observed_at_ms: i64,
        duration_us: Option<u64>,
    ) -> anyhow::Result<()> {
        let store = &bundle.stores[&source_id];
        let token = bundle.owner.source_token(source_id)?;
        let epoch = bundle.owner.try_write_epoch()?;
        let access = HumanSourceAccess::write(&epoch, &token)?;
        let req_id = format!("req-{tag}-{}", Uuid::new_v4());
        let eval_id = format!("unleash:eval:{tag}:{}", Uuid::new_v4());
        let req_hash = format!("sha256:{}", hex::encode(Sha256::digest(eval_id.as_bytes())));
        store.guard_v1_record_evaluation(
            Some(&access),
            NewGuardEvaluation {
                request_id: &req_id,
                evaluation_id: &eval_id,
                action_id: "action-fiab743",
                request_hash: &req_hash,
                decision,
                reason_code: "TEST_DECISION",
                reason_message: "FIAB-743 telemetry test evaluation",
                policy_version: "1",
                expires_at_ms: None,
                reasons: Vec::new(),
                subject_keys: &["agent:fiab743".to_owned()],
                approval_context_hash: None,
                consumed_approval_evaluation_id: None,
                require_local_human_approval: false,
                intent_digest:
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                target_scope: "project:fiab743",
                project_id: Some("fiab743"),
                agent_id: Some("fiab743"),
                data_workspace_id: None,
                data_workspace_slug: None,
                observed_at_ms,
                duration_us,
            },
            |eff| {
                Ok(json!({
                    "decision": eff.decision.as_str(),
                    "reason_code": eff.reason_code,
                })
                .to_string())
            },
            || Ok(()),
        )?;
        Ok(())
    }

    /// Bulk-insert valid hash-chained `guard_v1_evaluations` rows in bounded checked transactions
    /// so 4,096 future rows persist cleanly on disk well within the write-epoch lease.
    fn record_eval_batch(
        bundle: &HumanOwnedStartupBundle,
        source_id: Uuid,
        rows: &[(WireGuardDecision, i64, Option<u64>)],
    ) -> anyhow::Result<()> {
        let store = &bundle.stores[&source_id];
        let token = bundle.owner.source_token(source_id)?;
        let mut idx = 0usize;
        for chunk in rows.chunks(128) {
            let epoch = bundle.owner.try_write_epoch()?;
            let access = HumanSourceAccess::write(&epoch, &token)?;
            let mut db = store.db.lock().unwrap();
            let tx = store.begin_checked_scoped(&mut db, &access, StoreOperationClass::Business)?;
            for (decision, observed_at_ms, duration_us) in chunk {
                let req_id = format!("req-batch-{idx}");
                let eval_id = format!("unleash:eval:batch:{idx}");
                idx += 1;
                let req_hash =
                    format!("sha256:{}", hex::encode(Sha256::digest(eval_id.as_bytes())));
                let response_json = json!({
                    "decision": decision.as_str(),
                    "reason_code": "FUTURE_BATCH",
                })
                .to_string();
                let mut event = Event::new(EVALUATE_KIND);
                event.source = "ai-guard-gateway".into();
                event.provenance = "observed".into();
                event.coverage = "native".into();
                event.project_id = Some("fiab743".into());
                event.agent_id = Some("fiab743".into());
                event.decision = Some(Decision {
                    outcome: match decision {
                        WireGuardDecision::Allow => Outcome::Allow,
                        WireGuardDecision::Deny => Outcome::Deny,
                        WireGuardDecision::RequireApproval => Outcome::Review,
                    },
                    engine: "guard_v1".into(),
                    rule: "guard_v1:rev:1".into(),
                    reason: "FUTURE_BATCH".into(),
                });
                event.data = json!({
                    "request_id": &req_id,
                    "evaluation_id": &eval_id,
                    "action_id": "action-fiab743",
                    "request_hash": &req_hash,
                    "decision": decision.as_str(),
                    "reason_code": "FUTURE_BATCH",
                    "reason_message": "FIAB-743 future row",
                    "policy_version": "1",
                    "expires_at_ms": null,
                    "intent_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "target_scope": "project:fiab743",
                    "observed_at_ms": observed_at_ms,
                    "response_sha256": hex::encode(Sha256::digest(response_json.as_bytes())),
                });
                if let Some(dur) = duration_us {
                    event.data["duration_us"] = json!(dur);
                }
                let payload = serde_json::to_string(&event)?;
                let stored = store.append_in_transaction(&tx, event, payload)?;
                tx.execute(
                    "INSERT INTO guard_v1_evaluations(
                        request_id,evaluation_id,action_id,request_hash,decision,reason_code,
                        reason_message,policy_version,expires_at_ms,response_json,intent_digest,
                        target_scope,audit_seq,audit_hash,observed_at_ms
                     ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                    params![
                        req_id,
                        eval_id,
                        "action-fiab743",
                        req_hash,
                        decision.as_str(),
                        "FUTURE_BATCH",
                        "FIAB-743 future row",
                        "1",
                        Option::<i64>::None,
                        response_json,
                        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                        "project:fiab743",
                        stored.seq,
                        stored.hash,
                        observed_at_ms,
                    ],
                )?;
            }
            store.commit_checked(tx)?;
        }
        Ok(())
    }

    fn query_at(
        &self,
        bundle: &HumanOwnedStartupBundle,
        source_id: Uuid,
        scope: &AuthorizedScopeV1,
        window: TrendWindow,
        evaluated_at: DateTime<Utc>,
    ) -> anyhow::Result<GuardTelemetryResponseV1> {
        let store = &bundle.stores[&source_id];
        let token = bundle.owner.source_token(source_id)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        store.modern_guard_telemetry_at(
            &access,
            scope,
            window,
            &[],
            None,
            None,
            &self.redactor,
            evaluated_at,
        )
    }

    fn query_now(
        &self,
        bundle: &HumanOwnedStartupBundle,
        source_id: Uuid,
        scope: &AuthorizedScopeV1,
        window: TrendWindow,
    ) -> anyhow::Result<GuardTelemetryResponseV1> {
        let store = &bundle.stores[&source_id];
        let token = bundle.owner.source_token(source_id)?;
        let epoch = bundle.owner.try_read_epoch()?;
        let access = HumanSourceAccess::read(&epoch, &token)?;
        store.modern_guard_telemetry(&access, scope, window, &[], None, None, &self.redactor)
    }
}

fn bucket_totals(resp: &GuardTelemetryResponseV1) -> (u64, u64, u64, u64) {
    resp.buckets.iter().fold((0, 0, 0, 0), |acc, b| {
        assert_eq!(
            b.count,
            b.allow + b.deny + b.require_approval,
            "bucket count must equal sum of bucket verdicts"
        );
        (
            acc.0 + b.allow,
            acc.1 + b.deny,
            acc.2 + b.require_approval,
            acc.3 + b.count,
        )
    })
}

fn assert_totals_match_buckets(resp: &GuardTelemetryResponseV1, label: &str) {
    let (b_allow, b_deny, b_review, b_count) = bucket_totals(resp);
    let total_verdicts = resp.verdicts.allow + resp.verdicts.deny + resp.verdicts.require_approval;
    assert_eq!(
        (
            resp.verdicts.allow,
            resp.verdicts.deny,
            resp.verdicts.require_approval,
            total_verdicts,
        ),
        (b_allow, b_deny, b_review, b_count),
        "FIAB-743 ({label}): verdict totals must equal histogram bucket sums"
    );
}

/// FIAB-743: Across all 4 windows (`1h`, `6h`, `24h`, `7d`) and all boundary positions
/// (exact end, clock-back future, sub-millisecond fractional start, sub-millisecond fractional end),
/// verdicts, latency percentiles, and histogram buckets must evaluate the exact same half-open
/// interval `[window_start, evaluated_at)` — both live and after reopening the SQLite store.
#[test]
fn fiab_743_guard_telemetry_exact_boundaries_and_fractional_ms_across_all_windows()
-> anyhow::Result<()> {
    let windows = [
        ("1h", TrendWindow::Hour),
        ("6h", TrendWindow::SixHours),
        ("24h", TrendWindow::Day),
        ("7d", TrendWindow::Week),
    ];
    let exact_end = Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0).unwrap();
    let fractional_end = exact_end + TimeDelta::nanoseconds(500_000);

    for (win_name, window) in windows {
        let (bucket_count, bucket_width) = window_layout(window);
        let span = bucket_width * bucket_count;

        // 1. Exact end boundary (`observed_at_ms == evaluated_at`) must be excluded.
        // 2. Clock-back future (`observed_at_ms > evaluated_at`) must be excluded.
        // 3. Fractional start (`evaluated_at = exact + 0.5ms`, obs at `window_start.timestamp_millis()`
        //    which is 0.5ms before `window_start`) must be excluded.
        // 4. Fractional end (`evaluated_at = exact + 0.5ms`, obs at `evaluated_at.timestamp_millis()`
        //    which is 0.5ms before `evaluated_at`) must be included in BOTH totals, latency, and buckets.
        let cases: [(&str, DateTime<Utc>, i64, bool); 4] = [
            ("end", exact_end, exact_end.timestamp_millis(), false),
            (
                "clock-back",
                exact_end,
                (exact_end + TimeDelta::seconds(5)).timestamp_millis(),
                false,
            ),
            (
                "fractional-start",
                fractional_end,
                (fractional_end - span).timestamp_millis(),
                false,
            ),
            (
                "fractional-end",
                fractional_end,
                fractional_end.timestamp_millis(),
                true,
            ),
        ];

        for (case_name, eval_at, boundary_ms, boundary_included) in cases {
            let label = format!("{win_name}/{case_name}");
            let fixture = TelemetryFixture::create()?;
            let (bundle, source_id, scope) = fixture.open()?;
            let win_start = eval_at - span;
            let inside_allow_ms = (win_start + TimeDelta::seconds(10)).timestamp_millis();
            let inside_deny_ms = (eval_at - TimeDelta::seconds(10)).timestamp_millis();

            // Two valid in-window observations: 1.0ms (allow) and 3.0ms (deny).
            TelemetryFixture::record_eval(
                &bundle,
                source_id,
                "in-allow",
                WireGuardDecision::Allow,
                inside_allow_ms,
                Some(1_000),
            )?;
            TelemetryFixture::record_eval(
                &bundle,
                source_id,
                "in-deny",
                WireGuardDecision::Deny,
                inside_deny_ms,
                Some(3_000),
            )?;
            // Boundary probe observation: 65.0ms (require_approval) — would distort p95 from
            // 3.0ms to 65.0ms if wrongly included in totals/latency when absent from buckets.
            TelemetryFixture::record_eval(
                &bundle,
                source_id,
                "probe",
                WireGuardDecision::RequireApproval,
                boundary_ms,
                Some(65_000),
            )?;

            let live = fixture.query_at(&bundle, source_id, &scope, window, eval_at)?;
            drop(bundle);
            let (reopened_bundle, reopened_source, reopened_scope) = fixture.open()?;
            let reopened = fixture.query_at(
                &reopened_bundle,
                reopened_source,
                &reopened_scope,
                window,
                eval_at,
            )?;

            for (phase, resp) in [("live", &live), ("reopened", &reopened)] {
                let tag = format!("{label}/{phase}");
                assert_totals_match_buckets(resp, &tag);
                if boundary_included {
                    assert_eq!(resp.verdicts.allow, 1, "{tag}");
                    assert_eq!(resp.verdicts.deny, 1, "{tag}");
                    assert_eq!(resp.verdicts.require_approval, 1, "{tag}");
                    assert_eq!(resp.latency_ms.samples, 3, "{tag}");
                    assert_eq!(resp.latency_ms.p50, Some(3.0), "{tag}");
                    assert_eq!(resp.latency_ms.p95, Some(65.0), "{tag}");
                } else {
                    assert_eq!(resp.verdicts.allow, 1, "{tag}");
                    assert_eq!(resp.verdicts.deny, 1, "{tag}");
                    assert_eq!(resp.verdicts.require_approval, 0, "{tag}");
                    assert_eq!(resp.latency_ms.samples, 2, "{tag}");
                    assert_eq!(resp.latency_ms.p50, Some(1.0), "{tag}");
                    assert_eq!(resp.latency_ms.p95, Some(3.0), "{tag}");
                }
            }
        }
    }
    Ok(())
}

/// FIAB-743: `MAX_TELEMETRY_EVALUATIONS` (4,096) future-timestamped rows must NOT consume the
/// `LIMIT` budget and hide a valid in-window observation — verified across cold reopen and through
/// both `modern_guard_telemetry_at` and the live `modern_guard_telemetry` (`Utc::now()`) entrypoint.
#[test]
fn fiab_743_guard_telemetry_4096_future_rows_do_not_hide_in_window_observation()
-> anyhow::Result<()> {
    let fixture = TelemetryFixture::create()?;
    let (bundle, source_id, _scope) = fixture.open()?;

    let now = Utc::now();
    let in_window_ms = (now - TimeDelta::seconds(60)).timestamp_millis();
    let future_base_ms = (now + TimeDelta::hours(1)).timestamp_millis();

    // Seed 1 valid in-window observation (7.0 ms, allow).
    TelemetryFixture::record_eval(
        &bundle,
        source_id,
        "valid-in-window",
        WireGuardDecision::Allow,
        in_window_ms,
        Some(7_000),
    )?;

    // Seed 4,096 future observations (99.0 ms, deny) strictly after `now`.
    let future_rows: Vec<(WireGuardDecision, i64, Option<u64>)> = (0..MAX_TELEMETRY_EVALUATIONS)
        .map(|i| {
            (
                WireGuardDecision::Deny,
                future_base_ms + i as i64,
                Some(99_000),
            )
        })
        .collect();
    TelemetryFixture::record_eval_batch(&bundle, source_id, &future_rows)?;
    drop(bundle);

    // Reopen from disk to prove full SQLite + guard_v1 projection + hash-chain integrity.
    let (reopened_bundle, reopened_source, reopened_scope) = fixture.open()?;

    for (mode, resp) in [
        (
            "modern_guard_telemetry_at",
            fixture.query_at(
                &reopened_bundle,
                reopened_source,
                &reopened_scope,
                TrendWindow::Hour,
                now,
            )?,
        ),
        (
            "modern_guard_telemetry_live_now",
            fixture.query_now(
                &reopened_bundle,
                reopened_source,
                &reopened_scope,
                TrendWindow::Hour,
            )?,
        ),
    ] {
        assert_totals_match_buckets(&resp, mode);
        assert_eq!(resp.verdicts.allow, 1, "FIAB-743 ({mode}): allow count");
        assert_eq!(
            resp.verdicts.deny, 0,
            "FIAB-743 ({mode}): future rows leaked"
        );
        assert_eq!(resp.verdicts.require_approval, 0, "FIAB-743 ({mode})");
        assert_eq!(
            resp.latency_ms.samples, 1,
            "FIAB-743 ({mode}): sample count"
        );
        assert_eq!(resp.latency_ms.p50, Some(7.0), "FIAB-743 ({mode}): p50");
        assert_eq!(resp.latency_ms.p95, Some(7.0), "FIAB-743 ({mode}): p95");
    }
    Ok(())
}

#[test]
fn fiab_1472_latency_percentiles_sorts_once_and_preserves_exact_values() {
    // Empty slice -> (None, None)
    let mut empty: Vec<u64> = Vec::new();
    assert_eq!(latency_percentiles(&mut empty), (None, None));

    // Singleton -> identical p50 and p95 rounded to 0.1 ms
    let mut one = vec![1_250];
    assert_eq!(latency_percentiles(&mut one), (Some(1.3), Some(1.3)));

    // Unsorted 20-element population: latency_percentiles sorts once in-place
    // and reads both ranks via immutable percentile_ms(&[u64], pct).
    let mut samples: Vec<u64> = (1..=20).rev().map(|n| n * 1_000).collect();
    let (p50, p95) = latency_percentiles(&mut samples);
    assert!(
        samples.windows(2).all(|w| w[0] <= w[1]),
        "FIAB-1472: latency_percentiles must sort samples in-place once"
    );
    assert_eq!(p50, Some(10.0), "FIAB-1472: exact p50 on 20 samples");
    assert_eq!(p95, Some(19.0), "FIAB-1472: exact p95 on 20 samples");
    // Immutable slice reader must agree without mutating
    assert_eq!(percentile_ms(&samples, 0.50), p50);
    assert_eq!(percentile_ms(&samples, 0.95), p95);
}
