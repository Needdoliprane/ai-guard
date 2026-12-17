import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { compileFunction } from "node:vm";
import ts from "typescript";

function loadI18nMessages() {
  const file = new URL("../src/i18n/index.tsx", import.meta.url);
  const src = readFileSync(file, "utf8");
  const start = src.indexOf("const MESSAGES =");
  const end = src.indexOf("} as const;", start);
  const expr = src.slice(start + "const MESSAGES =".length, end + 1);
  return compileFunction(`return (${expr});`, [])();
}

function pending() {
  let fulfill;
  let reject;
  const promise = new Promise((res, rej) => {
    fulfill = res;
    reject = rej;
  });
  return { promise, fulfill, reject };
}

function mountUsageView(initialProps, locale = "fr") {
  const messages = loadI18nMessages();
  const file = new URL("../src/views/UsageView.tsx", import.meta.url);
  const require = createRequire(file);
  const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  });
  const humanApi = require("../human-api.ts");

  const slots = [];
  const effectEntries = [];
  let cursorIdx = 0;
  let props = initialProps;
  const labels = {
    locale,
    t: (key) => messages[locale][key] ?? key,
  };

  function useState(initial) {
    const k = cursorIdx++;
    if (!(k in slots)) slots[k] = typeof initial === "function" ? initial() : initial;
    return [
      slots[k],
      (next) => {
        slots[k] = typeof next === "function" ? next(slots[k]) : next;
      },
    ];
  }
  function useRef(initial) {
    const k = cursorIdx++;
    if (!(k in slots)) slots[k] = { current: initial };
    return slots[k];
  }
  function useCallback(fn, deps) {
    const k = cursorIdx++;
    const prev = slots[k];
    if (!prev || depsChanged(prev.deps, deps)) {
      slots[k] = { fn, deps };
    }
    return slots[k].fn;
  }
  function useMemo(fn, deps) {
    const k = cursorIdx++;
    const prev = slots[k];
    if (!prev || !deps || depsChanged(prev.deps, deps)) {
      slots[k] = { value: fn(), deps };
    }
    return slots[k].value;
  }
  function depsChanged(prev, next) {
    if (!prev || !next || prev.length !== next.length) return true;
    return next.some((v, i) => !Object.is(v, prev[i]));
  }
  const pendingEffects = [];
  function useEffect(fn, deps) {
    const k = cursorIdx++;
    const prev = effectEntries[k];
    if (!prev || depsChanged(prev.deps, deps)) {
      pendingEffects.push({ k, fn, deps });
    }
  }

  const hooks = { useState, useRef, useCallback, useMemo, useEffect, memo: (f) => f };
  const exportsObj = {};
  compileFunction(outputText, ["exports", "require"])(exportsObj, (spec) => {
    if (spec === "react") return hooks;
    if (spec.endsWith("i18n/index.tsx")) return { useI18n: () => labels };
    if (spec.endsWith("RelativeTime.tsx")) {
      return { RelativeTime: ({ iso, className }) => ({ type: "time", props: { dateTime: iso, className } }) };
    }
    if (spec.endsWith("QuotaGaugeChart.tsx")) {
      return { QuotaGaugeChart: ({ quota }) => ({ type: "QuotaGaugeChart", props: { quota } }) };
    }
    if (spec.endsWith("EmptyState.tsx")) {
      return { EmptyState: (p) => ({ type: "EmptyState", props: p }) };
    }
    if (spec.endsWith("Skeleton.tsx")) {
      return { TableSkeleton: (p) => ({ type: "TableSkeleton", props: p }) };
    }
    if (spec.endsWith(".tsx")) {
      return new Proxy({}, { get: (_, prop) => String(prop) });
    }
    return require(spec);
  });

  function collect(node, out) {
    if (Array.isArray(node)) {
      for (const child of node) collect(child, out);
      return;
    }
    if (!node || typeof node !== "object") return;
    if (node.props) {
      if (typeof node.type === "function") {
        collect(node.type(node.props), out);
        return;
      }
      out.push({ type: node.type, props: node.props });
      collect(node.props.action, out);
      collect(node.props.children, out);
    }
  }

  function render(nextProps) {
    if (nextProps) props = { ...props, ...nextProps };
    cursorIdx = 0;
    const tree = exportsObj.UsageView(props);
    const out = [];
    collect(tree, out);
    for (const eff of pendingEffects.splice(0)) {
      const prev = effectEntries[eff.k];
      if (prev?.cleanup) prev.cleanup();
      const cleanup = eff.fn();
      effectEntries[eff.k] = { deps: eff.deps, cleanup: typeof cleanup === "function" ? cleanup : null };
    }
    return out;
  }

  function unmount() {
    for (const entry of effectEntries) {
      if (entry?.cleanup) entry.cleanup();
    }
  }

  return { render, unmount, HumanApiError: humanApi.HumanApiError };
}

function makeRow(index, seconds) {
  const durationNs = BigInt(seconds) * 1_000_000_000n;
  const mem = 64n << 20n;
  return {
    attempt_id: `00000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}`,
    worker_id: "00000000-0000-4000-8000-000000000001",
    terminal_observation_id: `obs-${index}-${seconds}`,
    started_at: "2026-03-29T04:29:00Z",
    finished_at: new Date(Date.parse("2026-03-29T04:29:00Z") + seconds * 1000).toISOString(),
    duration_ns: String(durationNs),
    cpu_millicore_nanoseconds: String(100n * durationNs),
    memory_byte_nanoseconds: String(mem * durationNs),
    method_version: 1,
    billable: false,
    source: {
      authority_id: "example",
      runtime_kind: "docker",
      container_id: `ctr-${index}`,
      spec_hash: "a".repeat(64),
      provenance: "observed",
    },
  };
}

function makeQuota(evaluatedAt = "2026-03-29T04:30:00Z") {
  return {
    evaluated_at: evaluatedAt,
    source: "tenant_worker_reservations",
    max_timeout_seconds: "3600",
    quota: {
      max_active_workers: "10",
      max_cpu_millis: "2000",
      max_memory_bytes: String(64n << 20n),
      held_workers: "1",
      held_cpu_millis: "500",
      held_memory_bytes: String(32n << 20n),
    },
    read_receipt: {
      request_id: "00000000-0000-4000-8000-000000000099",
      audit_event_id: "00000000-0000-4000-8000-000000000098",
      received_at: evaluatedAt,
    },
  };
}

function makePage(secondsList, evaluatedAt, more = false) {
  return {
    evaluated_at: evaluatedAt,
    items: secondsList.map((s, i) => makeRow(i, s)),
    has_more: more,
    next_cursor: more ? "ab".repeat(16) : null,
    read_receipt: makeQuota(evaluatedAt).read_receipt,
  };
}

function makeContext(idSuffix = "a") {
  return {
    id: idSuffix.repeat(64),
    authorization_version: "b".repeat(64),
    operations: [
      { operation: "quota_read", permission: "granted", availability: "available" },
      { operation: "usage_read", permission: "granted", availability: "available" },
    ],
  };
}

function textOf(node) {
  if (node == null || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (typeof node === "object" && node.props) return textOf(node.props.children);
  return "";
}

function observe(nodes) {
  const rows = nodes
    .filter((n) => n.type === "tr" && Array.isArray(n.props.children) && n.props.children[0]?.type === "td")
    .map((n) => textOf(n.props.children[2]).trim());
  const banner = nodes.find((n) => n.props["data-testid"] === "usage-error-banner") ?? null;
  const statusLine = nodes.find((n) => n.props["data-testid"] === "usage-allocations-status") ?? null;
  const retryBtn = nodes.find((n) => n.props["data-testid"] === "usage-allocations-retry") ?? null;
  const nextBtn = nodes.find((n) => n.props["data-testid"] === "usage-page-next") ?? null;
  const nav = nodes.find((n) => n.props["data-testid"] === "usage-pagination-nav") ?? null;
  const quotaReadAt = nodes.find((n) => n.props["data-testid"] === "quota-read-at")?.props.dateTime ?? null;
  const allocReadAt = nodes.find((n) => n.props["data-testid"] === "allocation-read-at")?.props.dateTime ?? null;
  return {
    rows,
    banner,
    bannerRole: banner?.props.role ?? null,
    bannerText: banner ? textOf(banner) : null,
    statusText: statusLine ? textOf(statusLine) : null,
    retryBtn,
    nextBtn,
    nav,
    empty: nodes.some((n) => n.type === "EmptyState"),
    gauges: nodes.filter((n) => n.type === "QuotaGaugeChart").length,
    skeleton: nodes.some((n) => n.type === "TableSkeleton"),
    quotaReadAt,
    allocReadAt,
  };
}

test("RES-012: recognized timeouts (TimeoutError, 408, 504) retain last nonempty page only when quota succeeds or also times out (FR + EN)", async () => {
  for (const lang of ["fr", "en"]) {
    const view = mountUsageView({ api: { quota: async () => null, usage: async () => null }, context: makeContext(), refreshSignal: 0 }, lang);
    const { HumanApiError } = view;
    view.unmount();

    const recognizedTimeouts = [
      () => new DOMException("Read timed out", "TimeoutError"),
      () => new HumanApiError(408, "request_timeout", "Timeout 408", "retry"),
      () => new HumanApiError(504, "request_timeout", "Gateway timeout 504", "retry"),
    ];

    for (const makeTimeout of recognizedTimeouts) {
      for (const quotaMode of ["ok", "timeout"]) {
        const requests = [];
        let quotaStep = 0;
        const api = {
          quota: async () => {
            quotaStep++;
            if (quotaStep === 2 && quotaMode === "timeout") throw makeTimeout();
            return makeQuota(`2026-03-29T04:30:0${quotaStep}Z`);
          },
          usage: () => {
            const req = pending();
            requests.push(req);
            return req.promise;
          },
        };
        const mounted = mountUsageView({ api, context: makeContext(), refreshSignal: 0 }, lang);
        mounted.render();
        requests.at(-1).fulfill(makePage([5, 9], "2026-03-29T04:30:10Z", false));
        await setImmediate();
        const initial = observe(mounted.render());
        assert.deepEqual(initial.rows, ["5 s", "9 s"]);
        assert.equal(initial.allocReadAt, "2026-03-29T04:30:10Z");
        assert.equal(initial.quotaReadAt, "2026-03-29T04:30:01Z");

        // Refresh fails with recognized timeout (and an unchanged re-render must not repeat the read)
        mounted.render();
        assert.equal(requests.length, 1, "render alone must not repeat the read");
        mounted.render({ refreshSignal: 1 });
        assert.equal(requests.length, 2, "an explicit refresh must start one allocation read");
        requests.at(-1).reject(makeTimeout());
        await setImmediate();
        const stale = observe(mounted.render());
        assert.deepEqual(stale.rows, ["5 s", "9 s"], `${lang}/${quotaMode}: nonempty page retained on timeout`);
        assert.equal(stale.allocReadAt, "2026-03-29T04:30:10Z", `${lang}/${quotaMode}: prior read timestamp preserved`);
        assert.equal(
          stale.quotaReadAt,
          quotaMode === "ok" ? "2026-03-29T04:30:02Z" : null,
          `${lang}/${quotaMode}: quota timestamp reflects quota read independently`,
        );
        assert.equal(stale.bannerRole, "alert");
        assert.equal(stale.empty, false);
        assert.ok(stale.statusText?.includes(lang === "fr" ? "Données périmées" : "Stale data"));

        // Retry stays mounted and focusable while in-flight (role=status, loading=true, no HTML disabled)
        stale.retryBtn.props.onClick();
        const inFlight = observe(mounted.render());
        assert.equal(inFlight.bannerRole, "status");
        assert.equal(inFlight.retryBtn?.props.loading, true);
        assert.equal(inFlight.retryBtn?.props.disabled, undefined);

        // Retry recovers with latest rows and timestamps
        requests.at(-1).fulfill(makePage([12], "2026-03-29T04:35:00Z", false));
        await setImmediate();
        const recovered = observe(mounted.render());
        assert.deepEqual(recovered.rows, ["12 s"]);
        assert.equal(recovered.allocReadAt, "2026-03-29T04:35:00Z");
        assert.equal(recovered.banner, null);
        mounted.unmount();
      }
    }
  }
});

test("RES-012: non-timeout errors (generic, 500, 404, 401, 403, 429, or non-timeout quota error) clear rows fail-closed without EmptyState", async () => {
  const probe = mountUsageView({ api: { quota: async () => null, usage: async () => null }, context: makeContext(), refreshSignal: 0 }, "fr");
  const { HumanApiError } = probe;
  probe.unmount();

  const nonTimeoutErrors = [
    { label: "generic", usageErr: new Error("interrupted"), quotaErr: null },
    { label: "http-500", usageErr: new HumanApiError(500, "internal_error", "Internal error", "retry"), quotaErr: null },
    { label: "http-404", usageErr: new HumanApiError(404, "not_found", "Not found", "none"), quotaErr: null },
    { label: "http-401", usageErr: new HumanApiError(401, "authentication_required", "Unauthorized", "none"), quotaErr: null },
    { label: "http-403", usageErr: new HumanApiError(403, "permission_denied", "Forbidden", "none"), quotaErr: null },
    { label: "http-429-budget", usageErr: new HumanApiError(429, "audit_read_budget_exhausted", "Budget exhausted", "operator_retry"), quotaErr: null },
    { label: "http-408-wrong-action", usageErr: new HumanApiError(408, "request_timeout", "Timeout", "operator_retry"), quotaErr: null },
    { label: "http-504-wrong-code", usageErr: new HumanApiError(504, "audit_unavailable", "Gateway error", "retry"), quotaErr: null },
    {
      label: "timeout-usage-with-non-timeout-quota",
      usageErr: new DOMException("Timed out", "TimeoutError"),
      quotaErr: new Error("Quota store unavailable"),
    },
  ];

  for (const tc of nonTimeoutErrors) {
    let step = 0;
    const api = {
      quota: async () => {
        step++;
        if (step === 2 && tc.quotaErr) throw tc.quotaErr;
        return makeQuota(`2026-03-29T04:30:0${step}Z`);
      },
      usage: async () => {
        if (step === 2) throw tc.usageErr;
        return makePage([5], "2026-03-29T04:30:10Z", false);
      },
    };
    const mounted = mountUsageView({ api, context: makeContext(), refreshSignal: 0 }, "fr");
    mounted.render();
    await setImmediate();
    assert.deepEqual(observe(mounted.render()).rows, ["5 s"], `${tc.label}: initial row loaded`);

    mounted.render({ refreshSignal: 1 });
    await setImmediate();
    const after = observe(mounted.render());
    assert.deepEqual(after.rows, [], `${tc.label}: rows MUST be cleared fail-closed`);
    assert.equal(after.allocReadAt, null, `${tc.label}: allocation-read-at MUST disappear`);
    assert.equal(after.empty, false, `${tc.label}: MUST NEVER show EmptyState on error`);
    assert.equal(after.bannerRole, "alert", `${tc.label}: alert banner must be visible`);
    if (tc.quotaErr) {
      assert.equal(after.gauges, 0, `${tc.label}: quota cleared fail-closed on non-timeout quota error`);
      assert.equal(after.quotaReadAt, null);
    }
    mounted.unmount();
  }
});

test("RES-012: empty pages never become stale, synthetic empty with next_cursor keeps Next enabled, and context switch wipes state", async () => {
  // 1. Terminal empty before timeout -> cleared fail-closed on timeout (never stale empty)
  let calls = 0;
  const api = {
    quota: async () => makeQuota("2026-03-29T04:30:00Z"),
    usage: async () => {
      calls++;
      if (calls === 1) return makePage([], "2026-03-29T04:30:05Z", true);
      if (calls === 2) throw new DOMException("Timed out", "TimeoutError");
      return makePage([], "2026-03-29T04:30:15Z", false);
    },
  };
  const mounted = mountUsageView({ api, context: makeContext("a"), refreshSignal: 0 }, "en");
  mounted.render();
  await setImmediate();
  const syntheticEmpty = observe(mounted.render());
  assert.equal(syntheticEmpty.empty, true);
  assert.equal(Boolean(syntheticEmpty.nextBtn?.props["aria-disabled"]), false, "synthetic empty with next_cursor must keep Next enabled");

  mounted.render({ refreshSignal: 1 });
  await setImmediate();
  const afterTimeout = observe(mounted.render());
  assert.equal(afterTimeout.empty, false, "empty page must NEVER remain visible after timeout");
  assert.equal(afterTimeout.allocReadAt, null);
  assert.equal(afterTimeout.bannerRole, "alert");

  // 2. Context switch wipes retained quota & allocations immediately while next load is pending
  mounted.render({ refreshSignal: 2 });
  await setImmediate();
  assert.equal(observe(mounted.render()).empty, true);

  const blocked = pending();
  const nextApi = { quota: () => pending().promise, usage: () => blocked.promise };
  mounted.render({ api: nextApi, context: makeContext("c") });
  const cleared = observe(mounted.render());
  assert.equal(cleared.rows.length, 0);
  assert.equal(cleared.gauges, 0);
  assert.equal(cleared.empty, false);
  assert.equal(cleared.allocReadAt, null);
  assert.equal(cleared.quotaReadAt, null);
  mounted.unmount();
});
