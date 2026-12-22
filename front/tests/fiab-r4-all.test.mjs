import { afterEach } from "node:test";
const _openUis = [];
afterEach(() => { while (_openUis.length) { const x = _openUis.pop(); try { x.close(); } catch {} } });
function _track(ui) { _openUis.push(ui); return ui; }
import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { SessionMessageJourney } from "../src/session-message-flow.ts";
import { HumanApiError } from "../src/human-api.ts";
import { parseSessionConversation } from "../src/session-message-model.ts";
import {
  shallowView,
  shallowOverview,
  textOf,
  makeSummary,
  makeTrends,
  trendsCtx,
} from "./r2-view-harness.mjs";
import { catalogue, context, principal, resource, uuid, secondUuid } from "./human-fixtures.mjs";

const receipt = (opId, state = "acknowledged") => ({
  operation_id: opId,
  session_id: uuid,
  input_epoch: 1,
  delivery_state: state,
  audit_seq: 1,
  audit_hash: "a".repeat(64),
  accepted_at: "2026-12-21T10:00:00Z",
});

test("FIAB-1001: refresh in unknown phase reads pending operationId, not previous receipt", async () => {
  const ids = ["op-1", "op-2"];
  const journey = new SessionMessageJourney(() => ids.shift());
  await journey.send("msg-1", async (id) => receipt(id));
  assert.equal(journey.phase, "sent");
  assert.equal(journey.receipt.operation_id, "op-1");

  await journey.send("msg-2", async () => {
    throw new HumanApiError(503, "unavailable", "temporarily unavailable", "retry");
  });
  assert.equal(journey.phase, "unknown");
  assert.equal(journey.operationId, "op-2");

  const readIds = [];
  await journey.refresh(async (id) => {
    readIds.push(id);
    return receipt(id);
  });
  assert.deepEqual(readIds, ["op-2"], "FIAB-1001: must refresh pending op-2, not prior receipt op-1");
  assert.equal(journey.receipt.operation_id, "op-2");
  assert.equal(journey.phase, "sent");
});

test("FIAB-1002: stale refresh completion or rejection after reset does not overwrite current state", async () => {
  const journey = new SessionMessageJourney(() => "op-1");
  await journey.send("msg-1", async (id) => receipt(id));

  let resolveRead;
  const inflight = journey.refresh(
    () => new Promise((resolve) => { resolveRead = resolve; }),
  );
  journey.reset();
  assert.equal(journey.phase, "editing");
  assert.equal(journey.receipt, null);

  resolveRead(receipt("op-1"));
  await inflight;
  assert.equal(journey.phase, "editing", "FIAB-1002: stale refresh resolve must not restore sent phase");
  assert.equal(journey.receipt, null, "FIAB-1002: stale refresh resolve must not restore old receipt");

  // Also test stale rejection after reset
  await journey.send("msg-2", async (id) => receipt(id));
  let rejectRead;
  const inflightErr = journey.refresh(
    () => new Promise((_, reject) => { rejectRead = reject; }),
  );
  journey.reset();
  rejectRead(new HumanApiError(500, "internal", "boom", "retry"));
  await inflightErr;
  assert.equal(journey.error, null, "FIAB-1002: stale refresh rejection must not populate error after reset");
});

const sessionsCtx = {
  ...context(),
  operations: catalogue({
    resources_read: ["granted", "own_and_shared", "available"],
    session_message_send: ["granted", "own_and_shared", "available"],
  }),
};

test("FIAB-1003: SessionsView exposes 32-message truncation notice and empty-channel notice only when conversation is described", async () => {
  for (const locale of ["fr", "en"]) {
    let conv = parseSessionConversation({
      version: 1,
      session_id: uuid,
      tenant_id: sessionsCtx.tenant_id,
      source_id: "broker-1",
      input_epoch: 1,
      status: "active",
      provider: "codex",
      protocol: "deterministic_peer_v1",
      expires_at: "2099-01-01T00:00:00Z",
      conversation: { profile: "broker_execution_owned_v2", protocol: "deterministic_peer_v1", client_revision: "1" },
      messages_truncated: true,
      messages: [{ operation_id: secondUuid, input_epoch: 1, steps: [{ state: "queued", audit_seq: 1 }] }],
    }, uuid, sessionsCtx.tenant_id);

    const props = {
      api: {
        resources: async () => ({ items: [resource(uuid)], next_cursor: null }),
        sessionConversation: async () => conv,
      },
      context: sessionsCtx,
      principal,
      capabilities: { features: { persistent_sessions_enabled: false } },
      refreshSignal: 0,
    };
    const ui = _track(shallowView("views/SessionsView", "SessionsView", props, locale));
    ui.render();
    await ui.settle(); let nodes = await ui.settle();
    let allText = textOf(nodes);
    assert.ok(
      allText.includes(locale === "fr" ? "Historique partiel" : "Partial history"),
      `FIAB-1003 (${locale}): truncated conversation must show partial history notice`,
    );

    // Described channel with 0 messages -> empty notice
    conv = parseSessionConversation({
      version: 1,
      session_id: uuid,
      tenant_id: sessionsCtx.tenant_id,
      source_id: "broker-1",
      input_epoch: 1,
      status: "active",
      provider: "codex",
      protocol: "deterministic_peer_v1",
      expires_at: "2099-01-01T00:00:00Z",
      conversation: { profile: "broker_execution_owned_v2", protocol: "deterministic_peer_v1", client_revision: "1" },
      messages_truncated: false,
      messages: [],
    }, uuid, sessionsCtx.tenant_id);
    props.refreshSignal += 1;
    ui.render();
    await ui.settle(); nodes = await ui.settle();
    allText = textOf(nodes);
    assert.ok(
      allText.includes(locale === "fr" ? "Aucune consigne enregistrée." : "No recorded instructions."),
      `FIAB-1003 (${locale}): empty described channel must show no-instructions notice`,
    );
    ui.close();
  }
});

test("FIAB-1004: SessionsView displays exact localized closed_reason for all four causes and omits when absent", async () => {
  const cases = [
    ["expired", "Échéance atteinte", "Deadline reached"],
    ["channel_lost", "Canal perdu", "Channel lost"],
    ["attempt_ended", "Tentative terminée", "Attempt ended"],
    ["broker_rotated", "Changement de broker", "Broker changed"],
  ];
  for (const [reason, expectedFr, expectedEn] of cases) {
    for (const [locale, expected] of [["fr", expectedFr], ["en", expectedEn]]) {
      const conv = parseSessionConversation({
        version: 1,
        session_id: uuid,
        tenant_id: sessionsCtx.tenant_id,
        source_id: "broker-1",
        input_epoch: 1,
        status: "closed",
        closed_reason: reason,
        provider: "codex",
        protocol: "deterministic_peer_v1",
        expires_at: "2099-01-01T00:00:00Z",
        messages: [],
      }, uuid, sessionsCtx.tenant_id);
      const props = {
        api: {
          resources: async () => ({ items: [resource(uuid)], next_cursor: null }),
          sessionConversation: async () => conv,
        },
        context: sessionsCtx,
        principal,
        capabilities: { features: { persistent_sessions_enabled: false } },
        refreshSignal: 0,
      };
      const ui = _track(shallowView("views/SessionsView", "SessionsView", props, locale));
      ui.render();
      await ui.settle(); const nodes = await ui.settle();
      assert.ok(
        textOf(nodes).includes(expected),
        `FIAB-1004 (${locale}, ${reason}): expected "${expected}"`,
      );
      ui.close();
    }
  }
});

test("FIAB-1005: SessionsView preserves textarea focus and selection range across same-channel refresh", async () => {
  const conv = parseSessionConversation({
    version: 1,
    session_id: uuid,
    tenant_id: sessionsCtx.tenant_id,
    source_id: "broker-1",
    input_epoch: 1,
    status: "active",
    provider: "codex",
    protocol: "deterministic_peer_v1",
    expires_at: "2099-01-01T00:00:00Z",
    messages: [],
  }, uuid, sessionsCtx.tenant_id);

  let resolveSecond;
  let calls = 0;
  const props = {
    api: {
      resources: async () => ({ items: [resource(uuid)], next_cursor: null }),
      sessionConversation: () => {
        calls += 1;
        if (calls === 1) return Promise.resolve(conv);
        return new Promise((r) => { resolveSecond = () => r(conv); });
      },
    },
    context: sessionsCtx,
    principal,
    capabilities: { features: { persistent_sessions_enabled: false } },
    refreshSignal: 0,
  };

  const ui = _track(shallowView("views/SessionsView", "SessionsView", props, "fr"));
  ui.render();
  await ui.settle(); let nodes = await ui.settle();
  const textareaNode = nodes.find((n) => n["data-testid"] === "session-instruction-input");
  assert.ok(textareaNode, "instruction textarea must render");
  assert.ok(textareaNode.ref, "FIAB-1005: instruction textarea must attach a ref");

  const body = { tagName: "BODY" };
  const fakeDoc = { body, activeElement: null };
  let focused = 0;
  let restoredRange = null;
  const fakeTextarea = {
    ownerDocument: fakeDoc,
    selectionStart: 2,
    selectionEnd: 5,
    selectionDirection: "backward",
    focus(opts) {
      focused += 1;
      assert.deepEqual(opts, { preventScroll: true });
      fakeDoc.activeElement = fakeTextarea;
    },
    setSelectionRange(start, end, dir) {
      restoredRange = [start, end, dir];
    },
  };
  fakeDoc.activeElement = fakeTextarea;
  textareaNode.ref.current = fakeTextarea;

  // Trigger refresh -> textarea unmounts while loading, browser drops focus to body
  props.refreshSignal += 1;
  ui.render();
  fakeDoc.activeElement = body;
  ui.render(); // render loading state (convLoading = true, draftKey = null)

  // Resolve refresh -> textarea remounts
  resolveSecond();
  await setImmediate();
  ui.render();
  await setImmediate();
  ui.render();

  assert.equal(focused, 1, "FIAB-1005: focus must be restored to instruction textarea");
  assert.deepEqual(restoredRange, [2, 5, "backward"], "FIAB-1005: selection range and direction must be restored");
  ui.close();
});

test("FIAB-1006: OverviewView keeps displayed activityWindow tick format when period switches before reply arrives", async () => {
  const telemetry7d = {
    window: "7d",
    evaluated_at: "2026-12-21T10:00:00Z",
    read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
    verdicts: { allow: 10, deny: 0, require_approval: 0 },
    latency_ms: { samples: 10, p50: 12.0, p95: 25.0 },
    egress: { active_grants: 0, blocked_count: 0 },
    kill_switches: { active_count: 0 },
    buckets: [
      { start_at: "2026-12-20T00:00:00Z", end_at: "2026-12-21T00:00:00Z", allow: 10, deny: 0, require_approval: 0, p50_ms: 12.0, p95_ms: 25.0 },
    ],
  };

  let pending1h = false;
  const api = {
    readBudgetStopped: false,
    summary: async (win) => makeSummary(win, "2026-12-21T10:00:00Z", 10),
    journalTrends: async (win) => makeTrends(win, "2026-12-21T10:00:00Z", 10),
    guardTelemetry: (win) => {
      if (win === "1h") {
        pending1h = true;
        return new Promise(() => {});
      }
      return Promise.resolve(telemetry7d);
    },
    pendingApprovals: async () => ({ items: [] }),
  };

  const ui = _track(shallowOverview(api, "en"));
  ui.render();
  await ui.settle(); let nodes = await ui.settle();
  // Switch to 7d first and settle
  nodes.find((n) => n["data-testid"] === "overview-period-7d").onClick();
  ui.render();
  await ui.settle(); nodes = await ui.settle();
  const label7d = nodes.find((n) => Array.isArray(n.points)).points[0].label;
  assert.match(label7d, /Dec|20/, "7d tick should be calendar date");

  // Click 1h while 1h telemetry stays pending
  nodes.find((n) => n["data-testid"] === "overview-period-1h").onClick();
  nodes = ui.render();
  assert.equal(pending1h, true);
  const chartWhilePending = nodes.find((n) => Array.isArray(n.points));
  assert.equal(
    chartWhilePending.points[0].label,
    label7d,
    "FIAB-1006: pending 1h switch must not relabel still-displayed 7d buckets to HH:MM",
  );
  ui.close();
});

test("FIAB-1007: ActivityLatencyChart and OverviewView hide latency curves and adapt subtitle when no latency is measured", async () => {
  const telemetryNoLatency = {
    window: "24h",
    evaluated_at: "2026-12-21T10:00:00Z",
    read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T10:00:00Z" },
    verdicts: { allow: 5, deny: 1, require_approval: 0 },
    latency_ms: { samples: 0, p50: null, p95: null },
    egress: { active_grants: 0, blocked_count: 0 },
    kill_switches: { active_count: 0 },
    buckets: [
      { start_at: "2026-12-21T08:00:00Z", end_at: "2026-12-21T09:00:00Z", allow: 5, deny: 1, require_approval: 0, p50_ms: null, p95_ms: null },
    ],
  };

  for (const locale of ["fr", "en"]) {
    const api = {
      readBudgetStopped: false,
      summary: async (win) => makeSummary(win, "2026-12-21T10:00:00Z", 6),
      journalTrends: async () => null,
      guardTelemetry: async () => telemetryNoLatency,
      pendingApprovals: async () => ({ items: [] }),
    };
    const ui = _track(shallowOverview(api, locale));
    ui.render();
    await ui.settle(); const nodes = await ui.settle();
    const header = nodes.find((n) => typeof n.subtitle === "string" && n.subtitle.includes("24h"));
    assert.ok(header, "activity CardHeader must render");
    assert.ok(
      header.subtitle.includes(locale === "fr" ? "Aucune mesure de latence sur ces tranches" : "No latency measurements in these buckets"),
      `FIAB-1007 (${locale}): subtitle must state no latency measurements`,
    );
    ui.close();

    // Direct chart check
    const chart = _track(shallowView("components/charts/ActivityLatencyChart", "ActivityLatencyChart", {
      showLatency: true,
      points: [{ label: "08:00", rangeLabel: "08:00 – 09:00 UTC", allow: 5, deny: 1, review: 0, p50Ms: null, p95Ms: null }],
    }, locale));
    const chartNodes = chart.render();
    assert.ok(!textOf(chartNodes).includes("p50 (ms)"), `FIAB-1007 (${locale}): must not render p50 legend without latency`);
    assert.ok(!chartNodes.some((n) => n.yAxisId === "ms"), `FIAB-1007 (${locale}): must not render ms axis/lines without latency`);
    chart.close();
  }
});

test("FIAB-1008: UsageView allocation technical details include exact source bounds, ns duration, CPU/mem products, method and provenance", async () => {
  const usageCtx = {
    ...context(),
    operations: catalogue({
      quota_read: ["granted", "own_and_shared", "available"],
      usage_read: ["granted", "own_and_shared", "available"],
    }),
  };
  const alloc = {
    worker_id: uuid,
    attempt_id: secondUuid,
    started_at: "2026-12-21T09:00:00.123456789Z",
    finished_at: "2026-12-21T09:00:05.123456789Z",
    duration_ns: "5000000000",
    cpu_millicore_nanoseconds: "250000000000",
    memory_byte_nanoseconds: "536870912000000000",
    method_version: 2,
    source: {
      runtime_kind: "docker",
      container_id: "ctr-1",
      spec_hash: "b".repeat(64),
      authority_id: "auth-1",
    },
  };
  const api = {
    readBudgetStopped: false,
    quota: async () => ({
      max_timeout_seconds: "3600",
      evaluated_at: "2026-12-21T09:01:00Z",
      read_receipt: { request_id: "q-req", audit_event_id: "q-aud", received_at: "2026-12-21T09:01:00Z" },
      quota: { held_workers: "1", max_active_workers: "5", held_cpu_millis: "100", max_cpu_millis: "1000", held_memory_bytes: "1024", max_memory_bytes: "1048576" },
    }),
    usage: async () => ({
      items: [alloc],
      next_cursor: null,
      evaluated_at: "2026-12-21T09:01:00Z",
      read_receipt: { request_id: "u-req", audit_event_id: "u-aud", received_at: "2026-12-21T09:01:00Z" },
    }),
  };
  for (const locale of ["fr", "en"]) {
    const ui = _track(shallowView("views/UsageView", "UsageView", { api, context: usageCtx, refreshSignal: 0 }, locale));
    ui.render();
    await ui.settle(); const nodes = await ui.settle();
    const rowDetails = nodes.find(
      (n) => Array.isArray(n.entries) && n.entries.some((e) => e.label === "Worker ID" && e.value === uuid),
    );
    assert.ok(rowDetails, "allocation row TechDetailsButton must render");
    const values = new Map(rowDetails.entries.map((e) => [e.label, e.value]));
    assert.equal(values.get(locale === "fr" ? "Début" : "Started"), alloc.started_at, "FIAB-1008: started_at");
    assert.equal(values.get(locale === "fr" ? "Fin" : "Finished"), alloc.finished_at, "FIAB-1008: finished_at");
    assert.equal(values.get(locale === "fr" ? "Durée (ns)" : "Duration (ns)"), alloc.duration_ns, "FIAB-1008: duration_ns");
    assert.equal(values.get("CPU (mCPU·ns)"), alloc.cpu_millicore_nanoseconds, "FIAB-1008: cpu_millicore_nanoseconds");
    assert.equal(values.get(locale === "fr" ? "Mémoire (octet·ns)" : "Memory (byte·ns)"), alloc.memory_byte_nanoseconds, "FIAB-1008: memory_byte_nanoseconds");
    assert.equal(values.get(locale === "fr" ? "Méthode" : "Method"), "2", "FIAB-1008: method_version");
    assert.equal(values.get(ui.t("provenance")), ui.t("observed"), "FIAB-1008: provenance observed");
    ui.close();
  }
});
