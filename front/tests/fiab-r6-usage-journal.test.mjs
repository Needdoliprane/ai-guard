import { afterEach } from "node:test";
const _openUis = [];
afterEach(() => { while (_openUis.length) _openUis.pop().close(); });
function _track(ui) { _openUis.push(ui); return ui; }
import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { HumanApiError } from "../src/human-api.ts";
import { parseHumanEvent } from "../src/human-model.ts";
import { JOURNAL_MAX_EVENTS, LIVE_RETRY_DELAYS } from "../src/journal-store.ts";
import { shallowView, textOf } from "./r2-view-harness.mjs";
import { catalogue, context, event as baseEvent } from "./human-fixtures.mjs";

const usageCtx = {
  ...context(),
  operations: catalogue({
    quota_read: ["granted", "own_and_shared", "available"],
    usage_read: ["granted", "own_and_shared", "available"],
  }),
};

const streamCtx = {
  ...context(),
  operations: catalogue({
    events_stream: ["granted", "own_and_shared", "available"],
  }),
};

const mkEv = (n, extra = {}) =>
  parseHumanEvent({
    metadata: {
      ...baseEvent().metadata,
      id: "00000000-0000-4000-8000-" + String(n).padStart(12, "0"),
      ...extra,
    },
    content: null,
  }, "metadata");

test("FIAB-1259: UsageView readAt includes shortOffset to distinguish DST fallback hours", async () => {
  const prevTz = process.env.TZ;
  process.env.TZ = "Europe/Paris";
  try {
    const quotaAt = "2026-10-25T00:15:00Z";
    const usageAt = "2026-10-25T01:15:00Z";
    const api = {
      readBudgetStopped: false,
      quota: async () => ({
        max_timeout_seconds: "3600",
        evaluated_at: quotaAt,
        read_receipt: { request_id: "q1", audit_event_id: "qa1", received_at: quotaAt },
        quota: { held_workers: "0", max_active_workers: "5", held_cpu_millis: "0", max_cpu_millis: "1000", held_memory_bytes: "0", max_memory_bytes: "1048576" },
      }),
      usage: async () => ({
        items: [],
        next_cursor: null,
        evaluated_at: usageAt,
        read_receipt: { request_id: "u1", audit_event_id: "ua1", received_at: usageAt },
      }),
    };
    for (const locale of ["fr", "en"]) {
      const ui = _track(shallowView("views/UsageView", "UsageView", { api, context: usageCtx, refreshSignal: 0 }, locale));
      ui.render();
      const nodes = await ui.settle();
      const qTime = textOf([nodes.find((n) => n["data-testid"] === "quota-read-at")]);
      const aTime = textOf([nodes.find((n) => n["data-testid"] === "allocation-read-at")]);
      assert.notEqual(qTime, aTime, `FIAB-1259 (${locale}): DST fallback reads 1h apart must render distinct timestamps`);
      assert.match(qTime, /UTC\+2|GMT\+2/);
      assert.match(aTime, /UTC\+1|GMT\+1/);
      ui.close();
    }
  } finally {
    if (prevTz === undefined) delete process.env.TZ;
    else process.env.TZ = prevTz;
  }
});

test("FIAB-1304: JournalView exposes lastPageReceipt timestamp and receipt IDs across initial load and loadOlder", async () => {
  let pageNo = 0;
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => {
      pageNo += 1;
      return {
        items: [mkEv(pageNo)],
        next_cursor: pageNo === 1 ? "cur-2" : null,
        live_cursor: null,
        read_receipt: {
          request_id: `req-${pageNo}`,
          audit_event_id: `aud-${pageNo}`,
          received_at: `2026-12-21T09:0${pageNo}:00Z`,
        },
      };
    },
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  let receiptBtn = nodes.find((n) => Array.isArray(n.entries) && n.entries.some((e) => e.value === "req-1"));
  assert.ok(receiptBtn, "FIAB-1304: initial page receipt must be rendered");
  assert.ok(textOf(nodes).includes("Dernière page lue"));

  nodes.find((n) => n["data-testid"] === "journal-load-older").onClick();
  ui.render();
  nodes = await ui.settle();
  receiptBtn = nodes.find((n) => Array.isArray(n.entries) && n.entries.some((e) => e.value === "req-2"));
  assert.ok(receiptBtn, "FIAB-1304: loadOlder must update displayed page receipt");
  ui.close();
});

test("FIAB-1305: JournalView drops expired cursor on invalid_cursor, shows reload banner, and keeps search", async () => {
  let calls = 0;
  const api = {
    readBudgetStopped: false,
    recentEvents: async ({ cursor }) => {
      calls += 1;
      if (cursor) {
        throw new HumanApiError(400, "invalid_cursor", "cursor expired", "reload");
      }
      return {
        items: [mkEv(1, { actor_display_name: "Camille" })],
        next_cursor: "cur-expired",
        live_cursor: null,
        read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T09:00:00Z" },
      };
    },
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  nodes.find((n) => n["data-testid"] === "journal-search-input").onChange({ target: { value: "Camille" } });
  nodes = ui.render();

  nodes.find((n) => n["data-testid"] === "journal-load-older").onClick();
  ui.render();
  nodes = await ui.settle();
  assert.equal(nodes.find((n) => n["data-testid"] === "journal-load-older"), undefined, "FIAB-1305: expired cursor must hide loadOlder");
  assert.ok(textOf(nodes).includes("Position perdue"), "FIAB-1305: must show expired cursor message");
  assert.ok(nodes.find((n) => n["data-testid"] === "journal-newest"), "FIAB-1305: must offer reload from newest");
  assert.equal(nodes.find((n) => n["data-testid"] === "journal-search-input").value, "Camille", "FIAB-1305: search must be preserved");
  assert.equal(calls, 2);
  ui.close();
});

test("FIAB-1306: JournalView live stream deduplicates within same batch and counts distinct received rows", async () => {
  let pushBatch;
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({
      items: [mkEv(1)],
      next_cursor: null,
      live_cursor: "live-1",
      read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T09:00:00Z" },
    }),
    listen: (_opts, _sig, onBatch, onStatus) => {
      onStatus("live");
      pushBatch = onBatch;
      return new Promise(() => {});
    },
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: streamCtx, refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  assert.ok(textOf([nodes.find((n) => n["data-testid"] === "journal-live-badge")]).includes("reçus 0"));

  // Push a batch containing duplicate ev 2 twice + already seen ev 1 + new ev 3 -> only 2 distinct new rows!
  pushBatch({ items: [mkEv(1), mkEv(2), mkEv(2), mkEv(3)], has_more: false }, "live-2");
  nodes = ui.render();
  assert.ok(
    textOf([nodes.find((n) => n["data-testid"] === "journal-live-badge")]).includes("reçus 2"),
    "FIAB-1306: duplicate in same batch must count once",
  );
  assert.match(textOf([nodes.find((n) => n["data-testid"] === "journal-shown-count")]), /3 \/ 3/);
  ui.close();
});

test("FIAB-1307: JournalView warns when live arrivals trim window beyond 1000 rows and offers reload when nextCursor is null", async () => {
  let pushBatch;
  const initial = Array.from({ length: JOURNAL_MAX_EVENTS }, (_, i) => mkEv(i + 1));
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({
      items: initial,
      next_cursor: null,
      live_cursor: "live-1",
      read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T09:00:00Z" },
    }),
    listen: (_opts, _sig, onBatch, onStatus) => {
      onStatus("live");
      pushBatch = onBatch;
      return new Promise(() => {});
    },
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: streamCtx, refreshSignal: 0 }, "fr"));
  ui.render();
  let nodes = await ui.settle();
  pushBatch({ items: [mkEv(JOURNAL_MAX_EVENTS + 1)], has_more: false }, "live-2");
  nodes = ui.render();
  assert.ok(textOf(nodes).includes("Fenêtre partielle"), "FIAB-1307: must show partial window warning");
  assert.ok(nodes.find((n) => n["data-testid"] === "journal-restart-live"), "FIAB-1307: must offer reload button when nextCursor is null");
  ui.close();
});

test("FIAB-1308: JournalView live stream retries transient 503 from last cursor with bounded delays and marks stale until caught up", async (t) => {
  const scheduled = [];
  t.mock.method(globalThis, "setTimeout", (fn, delay) => {
    const token = { fn, delay, cleared: false };
    scheduled.push(token);
    return token;
  });
  t.mock.method(globalThis, "clearTimeout", (token) => {
    if (token) token.cleared = true;
  });

  const cursors = [];
  let attempt = 0;
  const api = {
    readBudgetStopped: false,
    recentEvents: async () => ({
      items: [mkEv(1)],
      next_cursor: null,
      live_cursor: "cur-0",
      read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T09:00:00Z" },
    }),
    listen: (opts, _sig, onBatch, onStatus) => {
      cursors.push(opts.cursor);
      attempt += 1;
      if (attempt === 1) {
        onStatus("live");
        onBatch({ items: [mkEv(2)], has_more: false }, "cur-1");
        return Promise.reject(new HumanApiError(503, "unavailable", "temp 503", "retry"));
      }
      onStatus("live");
      onBatch({ items: [mkEv(3)], has_more: false }, "cur-2");
      return new Promise(() => {});
    },
  };
  const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: streamCtx, refreshSignal: 0 }, "en"));
  ui.render();
  let nodes = await ui.settle();
  assert.equal(scheduled.length, 1, "FIAB-1308: transient 503 must schedule retry");
  assert.equal(scheduled[0].delay, LIVE_RETRY_DELAYS[0]);
  assert.ok(textOf(nodes).includes(ui.t("staleWarning")), "FIAB-1308: must show staleWarning during retry gap");

  scheduled[0].fn();
  await setImmediate();
  nodes = ui.render();
  assert.deepEqual(cursors, ["cur-0", "cur-1"], "FIAB-1308: retry must resume from last received cursor cur-1");
  assert.ok(!textOf(nodes).includes(ui.t("staleWarning")), "FIAB-1308: staleWarning clears once caught up");
  ui.close();
});

test("FIAB-1309: JournalView Markdown export uses one single ISO timestamp for filename and header", async (t) => {
  const prevDate = globalThis.Date;
  const prevBlob = globalThis.Blob;
  const prevDocument = globalThis.document;
  let calls = 0;
  const stamps = ["2026-12-21T23:59:59.999Z", "2026-12-22T00:00:00.001Z"];
  let downloaded = null;
  let capturedContent = "";

  class FakeDate extends prevDate {
    constructor(...args) {
      if (args.length === 0) super(stamps[Math.min(calls++, stamps.length - 1)]);
      else super(...args);
    }
  }
  globalThis.Date = FakeDate;
  globalThis.Blob = class { constructor(parts) { capturedContent = parts.join(""); } };
  t.mock.method(URL, "createObjectURL", () => "blob:md");
  t.mock.method(URL, "revokeObjectURL", () => {});
  globalThis.document = {
    createElement: () => ({ click() {}, remove() {}, set download(v) { downloaded = v; } }),
    body: { appendChild() {} },
  };
  try {
    const api = {
      readBudgetStopped: false,
      recentEvents: async () => ({
        items: [mkEv(1)],
        next_cursor: null,
        live_cursor: null,
        read_receipt: { request_id: "r1", audit_event_id: "a1", received_at: "2026-12-21T09:00:00Z" },
      }),
    };
    const ui = _track(shallowView("views/JournalView", "JournalView", { api, context: context(), refreshSignal: 0 }, "en"));
    ui.render();
    const nodes = await ui.settle();
    nodes.find((n) => n["data-testid"] === "journal-export-md").onSelect();
    assert.equal(downloaded, "ai-guard-journal-2026-12-21.md");
    assert.ok(
      capturedContent.includes("2026-12-21T23:59:59.999Z"),
      "FIAB-1309: Markdown header must use the exact same ISO instant as filename",
    );
    ui.close();
  } finally {
    globalThis.Date = prevDate;
    globalThis.Blob = prevBlob;
    globalThis.document = prevDocument;
  }
});

test("FIAB-1310: UsageView publishes arrived allocations page and read_receipt immediately during refresh while quota is still pending", async () => {
  let resolveQuota;
  let refreshCount = 0;
  const page = (reqId, at) => ({
    items: [],
    next_cursor: null,
    evaluated_at: at,
    read_receipt: { request_id: reqId, audit_event_id: "aud-" + reqId, received_at: at },
  });
  const api = {
    readBudgetStopped: false,
    quota: () => {
      refreshCount += 1;
      if (refreshCount === 1) {
        return Promise.resolve({
          max_timeout_seconds: "3600",
          evaluated_at: "2026-12-21T09:00:00Z",
          read_receipt: { request_id: "q-1", audit_event_id: "qa-1", received_at: "2026-12-21T09:00:00Z" },
          quota: { held_workers: "0", max_active_workers: "5", held_cpu_millis: "0", max_cpu_millis: "1000", held_memory_bytes: "0", max_memory_bytes: "1048576" },
        });
      }
      return new Promise((r) => { resolveQuota = r; });
    },
    usage: async () => page(refreshCount === 1 ? "u-1" : "u-2", refreshCount === 1 ? "2026-12-21T09:00:00Z" : "2026-12-21T09:05:00Z"),
  };
  const props = { api, context: usageCtx, refreshSignal: 0 };
  const ui = _track(shallowView("views/UsageView", "UsageView", props, "en"));
  ui.render();
  await ui.settle();

  // Trigger refresh where usage resolves immediately and quota hangs
  props.refreshSignal += 1;
  ui.render();
  await setImmediate();
  const nodesWhileQuotaPending = ui.render();
  const statusEl = nodesWhileQuotaPending.find((n) => n["data-testid"] === "allocation-read-at");
  assert.ok(statusEl, "FIAB-1310: arrived allocations page must be visible while quota is still pending");
  assert.equal(statusEl.dateTime, "2026-12-21T09:05:00Z");
  const receiptBtn = nodesWhileQuotaPending.find((n) => Array.isArray(n.entries) && n.entries.some((e) => e.value === "u-2"));
  assert.ok(receiptBtn, "FIAB-1310 + FIAB-1185: arrived allocation read_receipt must be visible while quota is pending");

  resolveQuota({
    max_timeout_seconds: "3600",
    evaluated_at: "2026-12-21T09:05:00Z",
    read_receipt: { request_id: "q-2", audit_event_id: "qa-2", received_at: "2026-12-21T09:05:00Z" },
    quota: { held_workers: "0", max_active_workers: "5", held_cpu_millis: "0", max_cpu_millis: "1000", held_memory_bytes: "0", max_memory_bytes: "1048576" },
  });
  await ui.settle();
  ui.close();
});
