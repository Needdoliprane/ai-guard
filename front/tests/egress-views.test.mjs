// Comprehensive tests for the 7 egress_* browser operations & views (Mandat 80):
// - Strict fail-closed wire models & URL builders (attempts, grants, coverage, summary, simulate)
// - HumanApiClient gating across all 7 egress_* ops + immediate 403 fail-closed clearing
// - FR & EN humanizers, zero banned jargon, zero inline style, honest direct-attempt sensor
import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { HumanApiClient, HumanApiError } from "../src/human-api.ts";
import { HumanContractError } from "../src/human-model.ts";
import {
  egressSimulateBody,
  humanEgressUrls,
  parseEgressAttempts,
  parseEgressCoverage,
  parseEgressGrants,
  parseEgressSimulateResult,
  parseEgressSummary,
} from "../src/egress-model.ts";
import {
  formatBytesShort,
  humanEgressConnectionStatus,
  humanEgressEnforcementMode,
  humanEgressOutcome,
  humanEgressReason,
  humanEgressSensorBackend,
  humanEgressStatus,
  humanEgressUncoveredPath,
} from "../src/human-display.ts";
import { catalogue, context, identity, secondUuid, tenantScope, uuid } from "./human-fixtures.mjs";

const frontRoot = fileURLToPath(new URL("../", import.meta.url));
const nowIso = "2026-12-16T15:30:00Z";
const receipt = { request_id: uuid, audit_event_id: secondUuid, received_at: nowIso };

const attemptsWire = () => ({
  version: 1,
  evaluated_at: nowIso,
  has_more: true,
  next_cursor: "42",
  items: [
    {
      attempt_id: "att-1",
      kind: "decision",
      decision_id: "dec-1",
      grant_id: null,
      session_id: secondUuid,
      session_label: "Session Analyse",
      worker_id: "wrk-1",
      destination: "api.github.com:443",
      host: "api.github.com",
      port: 443,
      protocol: "https",
      outcome: "review",
      reason: "not_in_policy",
      policy_source: "default_deny",
      connection_status: "not_observed",
      connection_failure: null,
      bytes_up: null,
      bytes_down: null,
      duration_ms: null,
      ipv4_no_route: null,
      ipv6_no_route: null,
      observed_at: nowIso,
      audit_seq: "43",
      can_approve: true,
    },
    {
      attempt_id: "att-2",
      kind: "direct_drop",
      decision_id: null,
      grant_id: null,
      session_id: secondUuid,
      session_label: "Session Analyse",
      worker_id: "wrk-1",
      destination: "direct-unmediated",
      host: "direct-unmediated",
      port: null,
      protocol: "tcp",
      outcome: "direct_drop",
      reason: "direct_egress_blocked",
      policy_source: "default_deny",
      connection_status: "failed",
      connection_failure: "direct_egress_blocked",
      bytes_up: null,
      bytes_down: null,
      duration_ms: null,
      ipv4_no_route: 3,
      ipv6_no_route: 1,
      observed_at: nowIso,
      audit_seq: "42",
      can_approve: false,
    },
  ],
  read_receipt: receipt,
});

const grantsWire = () => ({
  version: 1,
  evaluated_at: nowIso,
  items: [
    {
      grant_id: "tenant:tenant-a:r3",
      source_kind: "policy_scope",
      selector_kind: "tenant",
      session_id: null,
      session_label: "Tenant Astérive",
      revision: "3",
      epoch: "2",
      status: "active",
      destinations: [{ host: "api.github.com", port: 443, protocol: "https" }],
      approver_display_name: "Claire Moreau",
      reason: null,
      issued_at: nowIso,
      expires_at: "2026-12-17T15:30:00Z",
      revoked_at: null,
      can_revoke: true,
    },
    {
      grant_id: "grt-temp-1",
      source_kind: "temporary_grant",
      selector_kind: "session",
      session_id: secondUuid,
      session_label: "Session Analyse",
      revision: null,
      epoch: null,
      status: "revoke_requested",
      destinations: [{ host: "crates.io", port: 443, protocol: "https" }],
      approver_display_name: "Claire Moreau",
      reason: "Dépendance Rust temporaire",
      issued_at: nowIso,
      expires_at: "2026-12-16T19:30:00Z",
      revoked_at: null,
      can_revoke: false,
    },
  ],
  read_receipt: receipt,
});

const coverageWire = (platform = "macos") => ({
  version: 1,
  evaluated_at: nowIso,
  default_policy: "deny_all",
  enforcement_mode: platform === "linux" ? "web_egress_mediator" : "broker_proxy_v1",
  broker_proxy: { status: "active", open_channels: 2, last_channel_at: nowIso },
  web_egress_mediator: {
    status: platform === "linux" ? "configured" : "not_configured",
    revocation_latency_max_seconds: 30,
    enforces_pinned_ip_dial: true,
    enforces_ssrf_block: true,
  },
  direct_attempt_sensor: {
    status: platform === "linux" ? "observed" : "direct_attempts_unobserved",
    backend: platform === "linux" ? "k8s_cilium_hubble" : "unsupported_macos",
    host_platform: platform,
    observed_drops_total: platform === "linux" ? 4 : 0,
    last_observation_at: platform === "linux" ? nowIso : null,
    honesty_note:
      platform === "linux"
        ? "Direct blocked egress attempts are observed from host/CNI drop counters."
        : "Direct kernel/CNI drop counters are not observable on macOS.",
  },
  tls_inspection: {
    mode: "opaque_connect_tunnel",
    inspects_payload: false,
    note: "Opaque TCP CONNECT tunnel; TLS payload, headers, and URL paths are not decrypted.",
  },
  remote_tools: {
    web_tools_mediated: true,
    mcp_remote_mediated: true,
    uncovered_paths:
      platform === "linux"
        ? []
        : ["worker_v2_web_off_pod_mediator_unconfigured", "direct_attempt_kernel_counter_unobserved"],
  },
  read_receipt: receipt,
});

const summaryWire = () => ({
  version: 1,
  evaluated_at: nowIso,
  active_policies: 2,
  active_grants: 1,
  pending_reviews: 1,
  allowed_attempts: 12,
  denied_attempts: 4,
  direct_drops: 2,
  revoking_policies: 1,
  active_kill_switches: 0,
  default_deny_active: true,
  read_receipt: receipt,
});

const simulateWire = (verdict = "allow", reason = "allowed_by_policy") => ({
  version: 1,
  evaluated_at: nowIso,
  host: "api.github.com",
  port: 443,
  protocol: "https",
  session_id: null,
  verdict,
  reason_code: reason,
  matched_policy_id: verdict === "allow" ? "tenant:tenant-a:r3" : null,
  matched_grant_id: null,
  ssrf_blocked: reason === "ssrf_blocked",
  mutated: false,
  read_receipt: receipt,
});

test("egress-model: strict fail-closed URL builders & parsers for all 5 human egress routes", () => {
  assert.equal(
    humanEgressUrls.attempts({ limit: 25, cursor: "42", outcome: "review", host: "github" }),
    "/api/v1/human/egress/attempts?limit=25&cursor=42&outcome=review&host=github",
  );
  assert.throws(() => humanEgressUrls.attempts({ limit: 101 }), HumanContractError);
  assert.throws(() => humanEgressUrls.attempts({ cursor: "not-a-seq" }), HumanContractError);
  assert.equal(humanEgressUrls.grants({ limit: 50, status: "active" }), "/api/v1/human/egress/grants?limit=50&status=active");
  assert.throws(() => humanEgressUrls.grants({ status: "bogus" }), HumanContractError);

  const att = parseEgressAttempts(attemptsWire());
  assert.equal(att.items.length, 2);
  assert.equal(att.items[1].port, null);
  assert.equal(att.items[1].ipv4_no_route, 3);
  assert.throws(() => parseEgressAttempts({ ...attemptsWire(), has_more: true, next_cursor: null }), HumanContractError);
  assert.throws(() => parseEgressAttempts({ ...attemptsWire(), extra: 1 }), HumanContractError);

  const gr = parseEgressGrants(grantsWire());
  assert.equal(gr.items.length, 2);
  assert.equal(gr.items[1].status, "revoke_requested");

  const covMac = parseEgressCoverage(coverageWire("macos"));
  assert.equal(covMac.direct_attempt_sensor.status, "direct_attempts_unobserved");
  const covLinux = parseEgressCoverage(coverageWire("linux"));
  assert.equal(covLinux.direct_attempt_sensor.status, "observed");
  // Fail-closed platform honesty: macOS claiming `observed` MUST be rejected!
  const fakeMac = coverageWire("macos");
  fakeMac.direct_attempt_sensor.status = "observed";
  assert.throws(() => parseEgressCoverage(fakeMac), HumanContractError);
  // Fail-closed TLS honesty: inspects_payload=true MUST be rejected!
  const fakeTls = coverageWire("linux");
  fakeTls.tls_inspection.inspects_payload = true;
  assert.throws(() => parseEgressCoverage(fakeTls), HumanContractError);

  const sum = parseEgressSummary(summaryWire());
  assert.equal(sum.pending_reviews, 1);
  assert.equal(sum.direct_drops, 2);

  const simBody = JSON.parse(egressSimulateBody({ host: " api.github.com ", port: 443, protocol: "https" }));
  assert.deepEqual(simBody, { version: 1, host: "api.github.com", port: 443, protocol: "https", session_id: null });
  const simRes = parseEgressSimulateResult(simulateWire("deny", "ssrf_blocked"));
  assert.equal(simRes.ssrf_blocked, true);
  assert.equal(simRes.mutated, false);
  assert.throws(() => parseEgressSimulateResult({ ...simulateWire(), mutated: true }), HumanContractError);
});

test("HumanApiClient: wires all 5 new egress routes, gates by catalogue availability, and purges immediately on 403", async (t) => {
  const fullOps = catalogue({
    egress_policies_read: tenantScope,
    egress_attempts_read: tenantScope,
    egress_grants_read: tenantScope,
    egress_coverage_read: tenantScope,
    egress_summary_read: tenantScope,
    egress_grant_approve: tenantScope,
    egress_grant_revoke: tenantScope,
  });
  const adminCtx = { ...context("ctx-egress", "administration"), operations: fullOps };
  const calls = [];
  let force403Path = null;
  let invalidated = 0;

  const api = new HumanApiClient(
    "bearer-egress-token-0123456789",
    {
      onAuthentication: assert.fail,
      onContextInvalidated: () => {
        invalidated += 1;
      },
    },
    async (path, opts) => {
      calls.push({ path, method: opts.method ?? "GET", ctx: opts.headers["X-AiGuard-Context"] });
      if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [adminCtx] });
      if (force403Path && path.startsWith(force403Path)) return new Response("forbidden", { status: 403 });
      if (path.startsWith("/api/v1/human/egress/attempts")) return Response.json(attemptsWire());
      if (path.startsWith("/api/v1/human/egress/grants")) return Response.json(grantsWire());
      if (path === "/api/v1/human/egress/coverage") return Response.json(coverageWire("macos"));
      if (path === "/api/v1/human/egress/summary") return Response.json(summaryWire());
      if (path === "/api/v1/human/egress/simulate") return Response.json(simulateWire());
      return new Response("not found", { status: 404 });
    },
  );
  t.after(() => api.close());

  await api.identity();
  api.selectContext("ctx-egress");

  const [att, gr, cov, sum, sim] = await Promise.all([
    api.egressAttempts({ limit: 25, outcome: "review" }),
    api.egressGrants({ status: "active" }),
    api.egressCoverage(),
    api.egressSummary(),
    api.egressSimulate({ host: "api.github.com", port: 443, protocol: "https" }),
  ]);
  assert.equal(att.items.length, 2);
  assert.equal(gr.items.length, 2);
  assert.equal(cov.direct_attempt_sensor.status, "direct_attempts_unobserved");
  assert.equal(sum.active_policies, 2);
  assert.equal(sim.verdict, "allow");

  // Header-time 403 on each newly wired GET read must immediately invalidate context & throw 403.
  for (const route of ["/api/v1/human/egress/attempts", "/api/v1/human/egress/grants", "/api/v1/human/egress/coverage", "/api/v1/human/egress/summary"]) {
    const before = invalidated;
    force403Path = route;
    await api.identity();
    api.selectContext("ctx-egress");
    const call =
      route.endsWith("attempts")
        ? api.egressAttempts()
        : route.endsWith("grants")
          ? api.egressGrants()
          : route.endsWith("coverage")
            ? api.egressCoverage()
            : api.egressSummary();
    await assert.rejects(call, (err) => err instanceof HumanApiError && err.status === 403);
    assert.equal(invalidated, before + 1, `403 on ${route} must immediately retire context`);
  }

  // Unavailable operation must fail-closed before any network fetch!
  force403Path = null;
  const unservedCtx = {
    ...context("ctx-unserved", "administration"),
    operations: catalogue({
      egress_coverage_read: ["granted", "tenant", "not_in_this_build"],
    }),
  };
  let unservedFetch = 0;
  const api2 = new HumanApiClient(
    "bearer-egress-unserved-0123456789",
    { onAuthentication: assert.fail, onContextInvalidated: assert.fail },
    async (path) => {
      if (path === "/api/v1/human/identity") return Response.json({ ...identity(), contexts: [unservedCtx] });
      unservedFetch += 1;
      return Response.json(coverageWire("macos"));
    },
  );
  t.after(() => api2.close());
  await api2.identity();
  api2.selectContext("ctx-unserved");
  await assert.rejects(api2.egressCoverage(), (err) => err instanceof HumanApiError && err.status === 503);
  assert.equal(unservedFetch, 0, "unserved operation must never emit a fetch");
});

test("humanizers FR + EN cover all egress outcomes, reasons, sensor backends, and zero banned jargon", () => {
  for (const locale of ["fr", "en"]) {
    assert.ok(humanEgressStatus("revoke_requested", locale).length > 0);
    assert.ok(humanEgressOutcome("direct_drop", locale).length > 0);
    assert.ok(humanEgressConnectionStatus("not_observed", locale).length > 0);
    assert.ok(humanEgressReason("ssrf_blocked", locale).length > 0);
    assert.ok(humanEgressReason("kill_switch_revoked", locale).length > 0);
    assert.ok(humanEgressEnforcementMode("web_egress_mediator", locale).length > 0);
    assert.ok(humanEgressSensorBackend("k8s_cilium_hubble", locale).length > 0);
    assert.ok(humanEgressUncoveredPath("direct_attempt_kernel_counter_unobserved", locale).length > 0);
    assert.ok(formatBytesShort(2048, locale).length > 0);
  }
  assert.equal(humanEgressStatus("revoke_requested", "fr"), "En application");
  assert.doesNotMatch(humanEgressReason("kill_switch_revoked", "fr"), /kill-switch/i);
  assert.doesNotMatch(humanEgressReason("kill_switch_revoked", "en"), /kill-switch/i);
});

test("EgressView & all 4 modular sub-components wire all 7 egress_* ops, clear on 403/context switch, with 0 inline style & 0 banned jargon", () => {
  const files = [
    "src/views/EgressView.tsx",
    "src/components/egress/EgressCoveragePanel.tsx",
    "src/components/egress/EgressSimulatorCard.tsx",
    "src/components/egress/EgressGrantsPanel.tsx",
    "src/components/egress/EgressAttemptsPanel.tsx",
  ];
  const combined = files.map((f) => readFileSync(join(frontRoot, f), "utf8")).join("\n");

  for (const rel of files) {
    const src = readFileSync(join(frontRoot, rel), "utf8");
    assert.doesNotMatch(src, /\bstyle=\{\{/, `${rel} must never use inline style={{...}}`);
    assert.doesNotMatch(src, /\bGuardPort\b|\bJCS\b|\bHMAC\b|\bMode 2\b|\bowned_sources\b/i, `${rel} must not expose banned jargon`);
    assert.doesNotMatch(src, /kill-switch/i, `${rel} must not expose Kill-Switch jargon in facade`);
  }

  for (const op of [
    "egress_policies_read",
    "egress_attempts_read",
    "egress_grants_read",
    "egress_coverage_read",
    "egress_summary_read",
    "egress_grant_approve",
    "egress_grant_revoke",
  ]) {
    assert.ok(combined.includes(`"${op}"`), `EgressView must gate operation ${op}`);
  }

  for (const testId of [
    "egress-tabs-list",
    "egress-summary-kpi-grid",
    "egress-live-simulator",
    "egress-coverage-panel",
    "egress-direct-sensor-badge",
    "egress-tls-opaque-badge",
    "egress-pending-panel",
    "egress-grants-panel",
    "egress-revocations-panel",
    "egress-revocation-stepper",
    "egress-attempts-panel",
    "egress-denied-panel",
  ]) {
    assert.ok(combined.includes(testId), `missing required testId ${testId}`);
  }

  const egressView = readFileSync(join(frontRoot, "src/views/EgressView.tsx"), "utf8");
  assert.ok(egressView.includes("clearAllEgressData"), "EgressView must wipe state & open dialogs on 403/context switch");
  assert.ok(egressView.includes("isAuthRefusal"), "EgressView must detect 401/403 across all tab reads");

  const appTsx = readFileSync(join(frontRoot, "src/App.tsx"), "utf8");
  assert.match(appTsx, /<EgressView[\s\S]*key=\{JSON\.stringify\(\[context\.id,\s*context\.authorization_version\]\)\}/);
});
