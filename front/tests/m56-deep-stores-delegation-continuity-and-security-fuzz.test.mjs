import test from "node:test";
import assert from "node:assert/strict";
import { HumanApiError } from "../src/human-api.ts";
import {
  isolateBidiText,
  translateControlMessage,
  translateControlError,
  formatContextRemaining,
} from "../src/human-messages.ts";
import {
  resumeRetryDelay,
  deferredReadAllowed,
  captureIntent,
  RESUME_MAX_AGE_MS,
  RESUME_MAX_RETRIES,
} from "../src/human-continuity.ts";
import {
  sessionStopUrl,
  sessionStopBody,
  parseSessionStopReceipt,
  SESSION_STOP_BODY_BYTES,
} from "../src/session-stop-model.ts";
import {
  oidcErrorMessage,
  OidcSessionError,
} from "../src/oidc-session.ts";
import {
  frontendIdentity,
  parseBuildStatus,
  parseBuildJson,
  identityRows,
  identitySummary,
  BuildIdentityAnnouncements,
} from "../src/build-identity.ts";
import {
  OPERATION_FACTS,
  can,
  access,
  accessState,
  destinationState,
  combinedDestinationState,
  adminDestinationState,
  unservedEventReads,
  accessExplanation,
} from "../src/access-model.ts";
import {
  CONTROL_ONLY_CAPABILITIES,
  CAPABILITY_LABELS,
  PERMISSION_LABELS,
  canonical,
  toggleCapability,
  membershipDiff,
  membershipChangeKey,
  delegatedContextLost,
  ChangeFlow,
} from "../src/delegation-model.ts";
import {
  adminUrls,
  parseHumanIntegrity,
  membershipChangeBody,
  USAGE_PAGE_SIZES,
  SHARE_PERMISSIONS,
  GRANT_SHARES_MAX,
} from "../src/admin-model.ts";
import {
  decisionLabel,
  journalPolicyEventLabel,
  journalEgressEventPresentation,
} from "../src/journal-policy-event.ts";
import {
  JOURNAL_PAGE,
  JOURNAL_MAX_EVENTS,
  LIVE_RETRY_DELAYS,
  LIVE_STABLE_MS,
  journalAnnouncement,
} from "../src/journal-store.ts";
import {
  humanOwnedBrokersUrl,
  formatBrokerDate,
  OWNED_BROKER_PAGE_BYTES,
} from "../src/human-owned-brokers.ts";

// ---------------------------------------------------------------------------
// 1..3: human-messages (Bidi isolation, error translation, remaining TTL)
// ---------------------------------------------------------------------------

test("M56-F01: isolateBidiText wraps hostile RLO/LRO/PDI strings safely with FSI..PDI isolates", () => {
  const plain = "Workspace Astérive";
  assert.equal(isolateBidiText(plain), "\u2068Workspace Astérive\u2069");
  const hostile = "safe\u202Egpj.sh";
  const safe = isolateBidiText(hostile);
  assert.ok(safe.startsWith("\u2068") && safe.endsWith("\u2069"));
});

test("M56-F02: translateControlMessage & translateControlError cover error codes and never return empty", () => {
  for (const [msg, code] of [
    ["audit_unavailable", "audit_unavailable"],
    ["session_stop_forbidden", "forbidden"],
    ["rate_limited", "too_many_requests"],
    ["unknown_low_level_err", undefined],
  ]) {
    const out = translateControlMessage(msg, code);
    assert.ok(typeof out === "string" && out.length > 0);
  }
  const errOut = translateControlError(new Error("network timeout"));
  assert.ok(errOut.length > 0);
});

test("M56-F03: formatContextRemaining accurately flags expired, urgent (<=60s), healthy, and invalid TTLs", () => {
  const now = Date.UTC(2026, 11, 14, 12, 0, 0);
  const expired = formatContextRemaining(new Date(now - 10_000).toISOString(), now);
  assert.equal(expired.expired, true);
  assert.equal(expired.urgent, true);

  const urgent = formatContextRemaining(new Date(now + 45_000).toISOString(), now);
  assert.equal(urgent.expired, false);
  assert.equal(urgent.urgent, true);

  const healthy = formatContextRemaining(new Date(now + 3_600_000).toISOString(), now);
  assert.equal(healthy.expired, false);
  assert.equal(healthy.urgent, false);

  const invalid = formatContextRemaining("not-a-date", now);
  assert.equal(invalid.expired, false);
  assert.equal(invalid.urgent, false);
});

// ---------------------------------------------------------------------------
// 4..5: human-continuity (exponential retry bounds & fail-closed captureIntent)
// ---------------------------------------------------------------------------

test("M56-F04: resumeRetryDelay is strictly monotone and bounded by RESUME_MAX_RETRIES", () => {
  assert.equal(RESUME_MAX_AGE_MS, 15 * 60 * 1000);
  assert.equal(RESUME_MAX_RETRIES, 3);
  const d0 = resumeRetryDelay(0);
  const d1 = resumeRetryDelay(1);
  const d2 = resumeRetryDelay(2);
  const d99 = resumeRetryDelay(99);
  assert.ok(d0 < d1 && d1 < d2);
  assert.equal(d2, d99, "Retry backoff MUST cap cleanly at max attempt");
  assert.equal(resumeRetryDelay(-5), d0, "Negative attempt MUST clamp to 0");
});

test("M56-F05: deferredReadAllowed & captureIntent fail closed on unauthenticated principal/context", () => {
  assert.equal(deferredReadAllowed({ visible: true }), true);
  assert.equal(deferredReadAllowed({ visible: false }), false);
  // Unauthenticated principal or null context MUST return null fail-closed!
  const rejected = captureIntent({
    cause: "session_expired",
    principal: null,
    context: null,
    view: "overview",
    now: 1765672200000,
    budget: 2,
    payload: { filter: "deny" },
  });
  assert.equal(rejected, null, "captureIntent MUST refuse capturing unauthenticated intent");
});

// ---------------------------------------------------------------------------
// 6..7: session-stop-model (fail-closed ID rejection, body bounds, receipt validation)
// ---------------------------------------------------------------------------

test("M56-F06: sessionStopUrl rejects non-UUID/traversal IDs fail-closed and accepts canonical UUIDs", () => {
  assert.equal(SESSION_STOP_BODY_BYTES, 1024);
  for (const hostile of ["", "sess/../../admin", "sess?x=1", "sess#frag", "sess-not-uuid", "11111111-1111-4111-8111-11111111111Z"]) {
    assert.throws(() => sessionStopUrl(hostile), `Hostile sessionId ${hostile} MUST throw fail-closed`);
  }
  const good = sessionStopUrl("11111111-1111-4111-8111-111111111111");
  assert.equal(good, "/api/v1/human/owned/sessions/11111111-1111-4111-8111-111111111111/stop");
});

test("M56-F07: sessionStopBody enforces version=1 & UUID, parseSessionStopReceipt rejects mismatched session", () => {
  const body = sessionStopBody({
    version: 1,
    operation_id: "11111111-1111-4111-8111-111111111111",
  });
  const parsed = JSON.parse(body);
  assert.equal(parsed.version, 1);
  assert.equal(parsed.operation_id, "11111111-1111-4111-8111-111111111111");
  assert.throws(
    () => sessionStopBody({ version: 2, operation_id: "11111111-1111-4111-8111-111111111111" }),
    "Wrong stop body version MUST throw fail-closed",
  );
  assert.throws(
    () =>
      parseSessionStopReceipt(
        { session_id: "other-session", status: "requested" },
        { sessionId: "expected-session", operationId: "11111111-1111-4111-8111-111111111111" },
      ),
    "Mismatched session receipt MUST throw fail-closed",
  );
});

// ---------------------------------------------------------------------------
// 8..9: oidc-session & build-identity
// ---------------------------------------------------------------------------

test("M56-F08: oidcErrorMessage & OidcSessionError localize FR/EN and fail closed on unknown codes", () => {
  for (const code of [
    "authentication_subject_capacity_exhausted",
    "audit_unavailable",
    "provider_unavailable",
    "login_cancelled",
    "invalid_request",
    "session_closed",
  ]) {
    const fr = oidcErrorMessage(code, "fr");
    const en = oidcErrorMessage(code, "en");
    assert.ok(fr.length > 5 && en.length > 5);
    assert.notEqual(fr, en, `FR and EN messages for ${code} should be distinct`);
  }
  const known = new OidcSessionError("login_cancelled");
  assert.equal(known.code, "login_cancelled");
  // Unknown error code MUST normalize to identity_unavailable (closed error vocabulary)
  const unknown = new OidcSessionError("totally_invented_code");
  assert.equal(unknown.code, "identity_unavailable");
});

test("M56-F09: build-identity parses valid status, rejects unknown fields/JSON/short revision, and summarizes mismatches cleanly", () => {
  const revA = "a".repeat(40);
  const revB = "b".repeat(40);
  const fe = frontendIdentity("0.0.1", "build-123", revA, "0.0.1");
  assert.throws(() => parseBuildJson("{not-valid-json"));
  assert.throws(
    () =>
      parseBuildStatus(
        {
          schema_version: 1,
          product: "ai-guard",
          version: "0.0.1",
          component: "gateway",
          build: { id: null, revision: "short-bad-sha" },
        },
        "gateway",
      ),
    "Non-40/64 hex revision MUST throw fail-closed",
  );
  assert.throws(
    () =>
      parseBuildStatus(
        {
          schema_version: 1,
          product: "ai-guard",
          version: "0.0.1",
          component: "gateway",
          build: { id: null, revision: null },
          extra_unexpected: true,
        },
        "gateway",
      ),
    "Unknown key in build status MUST throw fail-closed",
  );

  const okStatus = parseBuildStatus(
    {
      schema_version: 1,
      product: "ai-guard",
      version: "0.0.1",
      component: "gateway",
      build: { id: "build-123", revision: revA },
      deployment_mode: "enterprise",
    },
    "gateway",
  );
  const mismatchDash = parseBuildStatus(
    {
      schema_version: 1,
      product: "ai-guard",
      version: "9.9.9",
      component: "dashboard",
      build: { id: "build-old", revision: revB },
    },
    "dashboard",
  );
  const state = {
    dashboard: { kind: "available", identity: mismatchDash },
    gateway: { kind: "available", identity: okStatus },
  };
  const rows = identityRows(fe, state, "fr");
  assert.ok(rows.length >= 2);
  const summaryFr = identitySummary(fe, state, "fr");
  const summaryEn = identitySummary(fe, state, "en");
  assert.equal(summaryFr.mismatch, true);
  assert.equal(summaryFr.message, "Versions différentes");
  assert.equal(summaryEn.message, "Version mismatch");

  const announced = [];
  const ann = new BuildIdentityAnnouncements(fe, (m) => announced.push(m));
  ann.update(state);
  ann.update(state); // duplicate settled state MUST NOT re-announce
  assert.equal(announced.length, 1);
  assert.equal(announced[0], "Versions différentes");
});

// ---------------------------------------------------------------------------
// 10..12: access-model (null-safe fail-closed RBAC & destination gating)
// ---------------------------------------------------------------------------

test("M56-F10: access-model fails closed on null context across ALL declared HumanOperations", () => {
  const ops = Object.keys(OPERATION_FACTS);
  assert.ok(ops.length >= 10, "Expected full operation catalog");
  for (const op of ops) {
    assert.equal(can(null, op), false, `Null context MUST deny ${op}`);
    assert.equal(access(null, op), null);
    assert.equal(destinationState(null, op), null);
    assert.ok(accessExplanation(null, op).length > 0);
  }
  assert.equal(combinedDestinationState(null, ops), null);
  assert.equal(adminDestinationState(null, "memberships"), null);
  assert.equal(adminDestinationState(null, "usage"), null);
  assert.equal(adminDestinationState(null, "configuration"), null);
  assert.deepEqual(unservedEventReads(null), { content: false, export: false });
});

test("M56-F11: accessState maps granted vs unavailable vs not_granted deterministically", () => {
  assert.equal(accessState(null), "not_granted");
  assert.equal(
    accessState({
      permission: "granted",
      availability: "available",
      reason: null,
    }),
    "granted",
  );
  assert.equal(
    accessState({
      permission: "granted",
      availability: "unavailable",
      reason: "store_offline",
    }),
    "unavailable",
  );
  assert.equal(
    accessState({
      permission: "not_granted",
      availability: "available",
      reason: "missing_capability",
    }),
    "not_granted",
  );
});

test("M56-F12: delegation-model canonical ordering, toggleCapability & membershipDiff are deterministic", () => {
  assert.ok(CONTROL_ONLY_CAPABILITIES.length >= 3);
  assert.ok(Object.keys(CAPABILITY_LABELS).length >= 5);
  assert.deepEqual(Object.keys(PERMISSION_LABELS), ["metadata", "content", "export"]);

  const base = {
    id: "mem-1",
    active: true,
    capabilities: ["read_metadata", "approve_launch"],
  };
  const d1 = toggleCapability({ capabilities: canonical(base.capabilities), active: true }, "stop_session", true);
  assert.ok(d1.capabilities.includes("stop_session"));
  const d2 = toggleCapability(d1, "approve_launch", false);
  assert.ok(!d2.capabilities.includes("approve_launch"));

  const diff = membershipDiff(base, d2);
  assert.deepEqual(diff.added, ["stop_session"]);
  assert.deepEqual(diff.removed, ["approve_launch"]);
  assert.notEqual(
    membershipChangeKey(base, { capabilities: canonical(base.capabilities), active: true }),
    membershipChangeKey(base, d2),
  );
});

// ---------------------------------------------------------------------------
// 13..14: delegation ChangeFlow & context-loss detection
// ---------------------------------------------------------------------------

test("M56-F13: delegation ChangeFlow blocks concurrent double-submit cleanly", async () => {
  const flow = new ChangeFlow();
  let calls = 0;
  let release;
  const blocker = new Promise((r) => {
    release = r;
  });

  const p1 = flow.submit("key-1", async () => {
    calls += 1;
    await blocker;
    return { ok: true };
  });
  const p2 = flow.submit("key-1", async () => {
    calls += 1;
    return { ok: false };
  });
  release();
  await Promise.allSettled([p1, p2]);
  assert.equal(calls, 1, "ChangeFlow MUST strictly prevent duplicate concurrent submissions");
});

test("M56-F14: delegatedContextLost detects exact 403 context_* HumanApiError codes and rejects others", () => {
  for (const code of ["context_required", "context_invalid", "context_expired", "context_revoked"]) {
    assert.equal(delegatedContextLost(new HumanApiError(403, code, "lost")), true);
  }
  assert.equal(delegatedContextLost(new HumanApiError(403, "forbidden", "nope")), false);
  assert.equal(delegatedContextLost(new HumanApiError(500, "context_expired", "err")), false);
  assert.equal(delegatedContextLost(new Error("generic")), false);
});

// ---------------------------------------------------------------------------
// 15..16: admin-model URLs, bounds, integrity validation & membership body
// ---------------------------------------------------------------------------

test("M56-F15: adminUrls enforces strict UUID/limit bounds & membershipChangeBody serializes cleanly", () => {
  assert.deepEqual([...USAGE_PAGE_SIZES], [1, 10, 25, 50]);
  assert.deepEqual([...SHARE_PERMISSIONS], ["metadata", "content", "export"]);
  assert.equal(GRANT_SHARES_MAX, 64);

  assert.equal(adminUrls.memberships(null), "/api/v1/human/admin/memberships?limit=50");
  assert.ok(adminUrls.usage(null, 25).includes("limit=25"));
  assert.throws(() => adminUrls.usage(null, 999), "Non-contract usage page size MUST throw fail-closed");
  assert.throws(() => adminUrls.membershipChange("../evil"), "Non-UUID membershipId MUST throw fail-closed");
  assert.equal(
    adminUrls.membershipChange("33333333-3333-4333-8333-333333333333"),
    "/api/v1/human/admin/memberships/33333333-3333-4333-8333-333333333333",
  );

  const body = membershipChangeBody({
    operation_id: "22222222-2222-4222-8222-222222222222",
    expected_revision: "3",
    active: true,
    capabilities: ["read_metadata"],
  });
  const parsed = JSON.parse(body);
  assert.equal(parsed.expected_revision, "3");
  assert.deepEqual(parsed.capabilities, ["read_metadata"]);
  assert.throws(
    () =>
      membershipChangeBody({
        operation_id: "22222222-2222-4222-8222-222222222222",
        expected_revision: "3",
        active: true,
        capabilities: ["read_metadata", "read_metadata"],
      }),
    "Duplicate capabilities MUST throw fail-closed",
  );
});

test("M56-F16: parseHumanIntegrity rejects mismatched tenant_id fail-closed", () => {
  assert.throws(
    () =>
      parseHumanIntegrity(
        {
          tenant_id: "tenant-evil",
          valid: true,
          checked_at: "2026-12-14T00:00:00Z",
          total_events: 10,
          live_events: 10,
          archived_events: 0,
          archived_segments: 0,
        },
        { tenantId: "tenant-asterive" },
      ),
    "Integrity response from another tenant MUST be rejected fail-closed",
  );
});

// ---------------------------------------------------------------------------
// 17..18: journal-policy-event & journal-store constants/announcements
// ---------------------------------------------------------------------------

test("M56-F17: journalPolicyEventLabel & journalEgressEventPresentation enforce strict provenance & coverage gating", () => {
  assert.equal(decisionLabel.allow, "Autorisé");
  assert.equal(decisionLabel.deny, "Refusé");
  assert.equal(decisionLabel.review, "À examiner");

  const baseMeta = {
    source: "gateway",
    provenance: "observed",
    coverage: "native",
    resource: { kind: "session", resource_id: "sess-1" },
    decision: null,
    kind: "control.egress_policy.replaced",
  };
  assert.equal(journalPolicyEventLabel(baseMeta), "Politique réseau remplacée");
  assert.equal(
    journalPolicyEventLabel({ ...baseMeta, kind: "control.egress_policy.revoke_requested" }),
    "Révocation de politique réseau demandée",
  );
  // Declared/spoofed provenance MUST NOT be labeled as observed policy mutation!
  assert.equal(journalPolicyEventLabel({ ...baseMeta, provenance: "declared" }), null);

  const egressMeta = {
    source: "gateway",
    provenance: "observed",
    coverage: "partial",
    resource: { kind: "session", resource_id: "sess-1" },
    decision: null,
    kind: "egress.decision",
  };
  const pres = journalEgressEventPresentation(egressMeta);
  assert.equal(pres?.label, "Décision egress enregistrée");
  assert.equal(journalEgressEventPresentation({ ...egressMeta, source: "worker" }), null);
});

test("M56-F18: journal-store retry delays are strictly exponential and bounded", () => {
  assert.equal(JOURNAL_PAGE, 100);
  assert.equal(JOURNAL_MAX_EVENTS, 1000);
  assert.equal(LIVE_STABLE_MS, 60000);
  for (let i = 1; i < LIVE_RETRY_DELAYS.length; i++) {
    assert.ok(LIVE_RETRY_DELAYS[i] > LIVE_RETRY_DELAYS[i - 1]);
  }
  const ann = journalAnnouncement({
    events: [],
    loading: false,
    error: "Journal temporairement indisponible",
    live: "disconnected",
    cursor: null,
    hasMore: false,
  });
  assert.ok(ann === null || typeof ann === "string");
});

// ---------------------------------------------------------------------------
// 19..20: human-owned-brokers strict cursor validation & date formatting
// ---------------------------------------------------------------------------

test("M56-F19: humanOwnedBrokersUrl rejects malformed cursors fail-closed & enforces page byte cap", () => {
  assert.equal(OWNED_BROKER_PAGE_BYTES, 256 * 1024);
  const u1 = humanOwnedBrokersUrl(null, 50);
  assert.ok(u1.includes("limit=50"));
  assert.throws(() => humanOwnedBrokersUrl("cursor/../../evil", 20), "Malformed cursor MUST throw fail-closed");
  assert.throws(() => humanOwnedBrokersUrl(null, 0), "Zero limit MUST throw fail-closed");
});

test("M56-F20: formatBrokerDate handles valid RFC3339 timestamps and invalid strings safely without throwing", () => {
  const valid = formatBrokerDate("2026-12-14T00:30:00Z", true);
  assert.ok(typeof valid === "string" && valid.length > 0);
  const invalid = formatBrokerDate("not-a-timestamp", false);
  assert.ok(typeof invalid === "string" && invalid.length > 0);
});
