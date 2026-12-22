import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { shallowView, textOf, collect } from "./r2-view-harness.mjs";
import { parseSessionConversation } from "../src/session-message-model.ts";
import { formatRelativeTime } from "../src/human-display.ts";
import { catalogue, context, principal, resource, uuid, secondUuid } from "./human-fixtures.mjs";

const sessionsCtx = {
  ...context(),
  operations: catalogue({
    resources_read: ["granted", "own_and_shared", "available"],
    session_launch_prepare: ["granted", "own_and_shared", "available"],
    session_launch: ["granted", "own_and_shared", "available"],
    session_message_send: ["granted", "own_and_shared", "available"],
  }),
};

test("FIAB-722: SessionsView clears disappeared launch target after exhaustive refresh, keeps on rename or partial page", async () => {
  const targetA = { launch_target_id: uuid, revision: "1", display_name: "Boreal", conversation: true };
  const targetARenamed = { launch_target_id: uuid, revision: "2", display_name: "Boreal Prime", conversation: true };
  const targetB = { launch_target_id: secondUuid, revision: "1", display_name: "Cedre", conversation: false };

  let targetResponse = { items: [targetA], next_cursor: null };
  const props = {
    api: {
      resources: async () => ({ items: [], next_cursor: null }),
      sessionTargets: async () => targetResponse,
      listPersistentWorkspaces: async () => [],
    },
    context: sessionsCtx,
    principal,
    capabilities: { features: { persistent_sessions_enabled: false } },
    refreshSignal: 0,
  };
  const ui = shallowView("views/SessionsView", "SessionsView", props, "fr");
  ui.render();
  let nodes = await ui.settle();

  // Select Boreal
  const combo = () => nodes.find((n) => n.ariaLabel === ui.t("chooseTarget"));
  combo().onChange(uuid);
  nodes = ui.render();
  assert.equal(combo().value, uuid);

  // 1. Rename keeps selection
  targetResponse = { items: [targetARenamed], next_cursor: null };
  props.refreshSignal += 1;
  ui.render();
  nodes = await ui.settle();
  nodes = ui.render();
  assert.equal(combo().value, uuid, "Renamed target must stay selected");

  // 2. Partial response (next_cursor != null) without targetA keeps selection
  targetResponse = { items: [targetB], next_cursor: "page-2" };
  props.refreshSignal += 1;
  ui.render();
  nodes = await ui.settle();
  nodes = ui.render();
  assert.equal(combo().value, uuid, "Partial target read must keep existing selection");

  // 3. Exhaustive response (next_cursor == null) without targetA clears selection
  targetResponse = { items: [targetB], next_cursor: null };
  props.refreshSignal += 1;
  ui.render();
  nodes = await ui.settle();
  nodes = ui.render();
  assert.equal(combo().value, "", "FIAB-722: exhaustive refresh omitting target must clear selection");
  ui.close();
});

test("FIAB-723: SessionsView isolates progress stages and latest delivery status to the active input_epoch (reconciled with FIAB-337)", async () => {
  const epoch1Steps = [
    { state: "queued", audit_seq: 1 },
    { state: "emission_authorized", audit_seq: 2 },
    { state: "transmitted", audit_seq: 3 },
    { state: "acknowledged", audit_seq: 4 },
  ];
  const emptyEpoch2 = parseSessionConversation({
    version: 1,
    session_id: uuid,
    tenant_id: sessionsCtx.tenant_id,
    source_id: "broker-1",
    input_epoch: 2,
    status: "active",
    provider: "codex",
    protocol: "deterministic_peer_v1",
    expires_at: "2099-01-01T00:00:00Z",
    conversation: { profile: "broker_execution_owned_v2", protocol: "deterministic_peer_v1", client_revision: "1" },
    messages: [
      { operation_id: secondUuid, input_epoch: 1, steps: epoch1Steps },
    ],
  }, uuid, sessionsCtx.tenant_id);

  const epoch2Uncertain = parseSessionConversation({
    version: 1,
    session_id: uuid,
    tenant_id: sessionsCtx.tenant_id,
    source_id: "broker-1",
    input_epoch: 2,
    status: "closed",
    closed_reason: "channel_lost",
    provider: "codex",
    protocol: "deterministic_peer_v1",
    expires_at: "2099-01-01T00:00:00Z",
    conversation: { profile: "broker_execution_owned_v2", protocol: "deterministic_peer_v1", client_revision: "1" },
    messages: [
      { operation_id: secondUuid, input_epoch: 1, steps: epoch1Steps },
      {
        operation_id: "33333333-3333-4333-8333-333333333333",
        input_epoch: 2,
        closed_reason: "channel_lost",
        steps: [
          { state: "queued", audit_seq: 5 },
          { state: "delivery_uncertain", audit_seq: 6 },
        ],
      },
    ],
  }, uuid, sessionsCtx.tenant_id);

  let currentConv = emptyEpoch2;
  const props = {
    api: {
      resources: async () => ({ items: [resource(uuid)], next_cursor: null }),
      sessionTargets: async () => ({ items: [], next_cursor: null }),
      sessionConversation: async () => currentConv,
      listPersistentWorkspaces: async () => [],
    },
    context: sessionsCtx,
    principal,
    capabilities: { features: { persistent_sessions_enabled: false } },
    refreshSignal: 0,
  };
  const ui = shallowView("views/SessionsView", "SessionsView", props, "fr");
  ui.render();
  let nodes = await ui.settle();
  nodes = await ui.settle();

  // Epoch 2 has NO messages of its own -> 0 reached emerald stages and NO status from epoch 1!
  const reachedStages1 = nodes.filter((n) => n.tag === "li" && String(n.className || "").includes("emerald-border"));
  assert.equal(reachedStages1.length, 0, "FIAB-723: empty epoch 2 must not mark epoch 1 stages as reached");
  const status1 = nodes.find((n) => n.role === "status" && textOf(n.children).includes("Dernière étape"));
  assert.equal(status1, undefined, "FIAB-723 + FIAB-337: empty epoch 2 must not display epoch 1 latest state");

  // Epoch 2 receives a message with delivery_uncertain -> only epoch 2 stage (accepted) + delivery_uncertain status
  currentConv = epoch2Uncertain;
  props.refreshSignal += 1;
  ui.render();
  nodes = await ui.settle();
  nodes = await ui.settle();
  const reachedStages2 = nodes.filter((n) => n.tag === "li" && String(n.className || "").includes("emerald-border"));
  assert.equal(reachedStages2.length, 1, "Epoch 2 message has only 1 standard stage (accepted) reached");
  const status2 = nodes.find((n) => n.role === "status" && textOf(n.children).includes("Dernière étape"));
  assert.ok(status2 && textOf(status2.children).includes("Livraison incertaine"));
  ui.close();
});

test("FIAB-725: JournalView pauses live stream on hidden tab, ignores late events, and reloads page 1 on return", async () => {
  const listeners = new Map();
  const prevDocument = globalThis.document;
  globalThis.document = {
    visibilityState: "visible",
    addEventListener: (type, fn) => listeners.set(type, fn),
    removeEventListener: (type) => listeners.delete(type),
  };
  try {
    const streams = [];
    let recentCalls = 0;
    const makeEv = (id) => ({
      metadata: {
        id: String(id),
        received_at: `2026-12-20T10:00:0${id}Z`,
        kind: "allocation.finished",
        source: "worker",
        provenance: "observed",
        decision: "allow",
        resource: { kind: "project", resource_id: `p-${id}` },
        resource_display_name: `Projet ${id}`,
      },
    });
    const journalCtx = {
      ...context(),
      operations: catalogue({
        events_stream: ["granted", "own_and_shared", "available"],
        journal_trends_read: ["granted", "own_and_shared", "available"],
      }),
    };
    const ui = shallowView("views/JournalView", "JournalView", {
      api: {
        readBudgetStopped: false,
        recentEvents: async () => {
          recentCalls += 1;
          return {
            items: [makeEv(recentCalls)],
            next_cursor: null,
            live_cursor: `live-${recentCalls}`,
          };
        },
        journalTrends: async () => ({ buckets: [] }),
        listen: async (_q, signal, publish, onStatus) => {
          onStatus("live");
          streams.push({ signal, publish, onStatus });
        },
      },
      context: journalCtx,
      refreshSignal: 0,
    }, "fr");

    ui.render();
    let nodes = await ui.settle();
    assert.equal(recentCalls, 1);
    assert.equal(streams.length, 1);
    assert.equal(streams[0].signal.aborted, false);
    assert.ok(textOf(nodes.find((n) => n["data-testid"] === "journal-live-badge")?.children).includes(ui.t("liveConnected")));

    // Hide tab -> aborts stream, shows paused badge, ignores late event
    globalThis.document.visibilityState = "hidden";
    listeners.get("visibilitychange")?.();
    nodes = ui.render();
    assert.equal(streams[0].signal.aborted, true, "FIAB-725: stream must be aborted when tab is hidden");
    assert.ok(
      textOf(nodes.find((n) => n["data-testid"] === "journal-live-badge")?.children).includes("En pause"),
      "FIAB-725: badge must announce liveSuspended while tab is hidden",
    );
    streams[0].publish({ items: [makeEv(9)] });
    nodes = ui.render();
    assert.ok(!nodes.map((n) => textOf(n.children)).join(" ").includes("Projet 9"), "Late event while hidden must be ignored");

    // Return to visible -> reloads page 1 and opens a fresh stream
    globalThis.document.visibilityState = "visible";
    listeners.get("visibilitychange")?.();
    nodes = await ui.settle();
    assert.equal(recentCalls, 2, "FIAB-725: returning to visible must reload the latest page");
    assert.equal(streams.length, 2, "FIAB-725: returning to visible must open a new live stream");
    ui.close();
  } finally {
    globalThis.document = prevDocument;
  }
});

test("FIAB-777: formatRelativeTime exact tooltip distinguishes DST fallback hours in Europe/Paris", () => {
  const prevTz = process.env.TZ;
  process.env.TZ = "Europe/Paris";
  try {
    for (const locale of ["fr", "en"]) {
      const first = formatRelativeTime("2026-10-25T00:15:00Z", locale, Date.parse("2026-10-25T03:00:00Z"));
      const second = formatRelativeTime("2026-10-25T01:15:00Z", locale, Date.parse("2026-10-25T03:00:00Z"));
      assert.notEqual(
        first.exact,
        second.exact,
        `FIAB-777 (${locale}): DST fallback hours 00:15Z and 01:15Z in Europe/Paris must have distinct exact titles (${first.exact} vs ${second.exact})`,
      );
    }
  } finally {
    if (prevTz === undefined) delete process.env.TZ;
    else process.env.TZ = prevTz;
  }
});

test("FIAB-778: ActivityLatencyChart tooltip formats p50 and p95 decimals using active locale", () => {
  const point = {
    label: "10:00",
    rangeLabel: "10:00 – 10:05 UTC",
    allow: 10,
    deny: 0,
    review: 0,
    p50Ms: 1.5,
    p95Ms: 1219.5,
  };
  for (const locale of ["fr", "en"]) {
    const ui = shallowView("components/charts/ActivityLatencyChart", "ActivityLatencyChart", {
      points: [point],
      showLatency: true,
    }, locale);
    const nodes = ui.render();
    const tooltip = nodes.find((n) => typeof n.content === "function");
    assert.ok(tooltip);
    const rendered = collect(tooltip.content({ active: true, payload: [{ payload: point }] }));
    const text = rendered.map((n) => textOf(n.children)).join(" ");
    const numTag = locale === "fr" ? "fr-FR" : "en-US";
    const expectedP50 = `${(1.5).toLocaleString(numTag, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} ms`;
    const expectedP95 = `${(1219.5).toLocaleString(numTag, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} ms`;
    assert.ok(text.includes(expectedP50), `FIAB-778 (${locale}): expected p50 ${expectedP50} in "${text}"`);
    assert.ok(text.includes(expectedP95), `FIAB-778 (${locale}): expected p95 ${expectedP95} in "${text}"`);
    ui.close();
  }
});
