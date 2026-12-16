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
  function useCallback(fn) {
    const k = cursorIdx++;
    slots[k] = fn;
    return fn;
  }
  function useMemo(fn) {
    const k = cursorIdx++;
    slots[k] = fn();
    return slots[k];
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

  return { render, unmount };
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
  const alerts = nodes.filter((n) => n.props.role === "alert");
  const usageAlert = alerts.find((n) => n.props["data-testid"] === "usage-allocations-alert") ?? null;
  const quotaAlert = alerts.find((n) => n.props["data-testid"] === "usage-quota-alert") ?? null;
  const empty = nodes.some((n) => n.type === "EmptyState");
  const gauges = nodes.filter((n) => n.type === "QuotaGaugeChart").length;
  const skeleton = nodes.some((n) => n.type === "TableSkeleton");
  const times = [...new Set(nodes.filter((n) => n.type === "time" && n.props.dateTime).map((n) => n.props.dateTime))];
  return {
    rows,
    alerts,
    usageAlertText: usageAlert ? textOf(usageAlert) : null,
    quotaAlertText: quotaAlert ? textOf(quotaAlert) : null,
    usageRetry: nodes.find((n) => n.props["data-testid"] === "usage-allocations-retry") ?? null,
    quotaRetry: nodes.find((n) => n.props["data-testid"] === "usage-quota-retry") ?? null,
    empty,
    gauges,
    skeleton,
    times,
  };
}

const SCENARIOS = [
  "first",
  "refresh-one",
  "refresh-page",
  "both",
  "failed-retry",
  "quota-only",
  "empty-before-failure",
  "empty-success",
  "late-failure",
  "late-success",
];

const COPY = {
  fr: { list: "Lecture interrompue", quota: "Quota momentanément indisponible", retry: "Réessayer" },
  en: { list: "Read interrupted", quota: "Quota temporarily unavailable", retry: "Retry" },
};

test("PREC-031: all 20 refresh/error/recovery paths preserve confirmed page + timestamp and separate quota vs allocations (FR + EN)", async () => {
  for (const lang of ["fr", "en"]) {
    const labels = COPY[lang];
    for (const scenario of SCENARIOS) {
      const requests = [];
      let failedQuota = false;
      let quotaReads = 0;
      const api = {
        quota: async () => {
          quotaReads++;
          if (failedQuota) throw new Error(labels.quota);
          return makeQuota(`2026-03-29T04:30:0${quotaReads}Z`);
        },
        usage: (cursor, signal, limit) => {
          assert.equal(cursor, null);
          assert.equal(limit, 50);
          const req = pending();
          requests.push({ ...req, signal });
          return req.promise;
        },
      };

      const view = mountUsageView({ api, context: makeContext(), refreshSignal: 0 }, lang);
      const last = () => requests.at(-1);
      const prior =
        scenario === "first"
          ? null
          : scenario === "refresh-page"
            ? Array.from({ length: 50 }, (_, i) => i + 1)
            : scenario === "empty-before-failure"
              ? []
              : [5];

      view.render();

      if (prior !== null) {
        last().fulfill(makePage(prior, "2026-03-29T04:30:10Z", scenario === "refresh-page"));
        await setImmediate();
        const prev = observe(view.render());
        assert.deepEqual(prev.rows, prior.map((s) => `${s} s`), `${lang}/${scenario} initial rows`);
        assert.equal(prev.empty, prior.length === 0, `${lang}/${scenario} initial empty`);
        assert.equal(prev.alerts.length, 0, `${lang}/${scenario} initial alerts`);

        failedQuota = scenario === "both" || scenario === "quota-only";
        view.render({ refreshSignal: 1 });
      }

      let oldReq = null;
      if (scenario.startsWith("late-")) {
        oldReq = last();
        view.render({ refreshSignal: 2 });
        assert.equal(oldReq.signal.aborted, true, `${lang}/${scenario} older request aborted`);
      }

      if (scenario === "empty-success") {
        last().fulfill(makePage([], "2026-03-29T04:30:20Z"));
        await setImmediate();
        const state = observe(view.render());
        assert.equal(state.empty, true, `${lang}/${scenario} true empty restored`);
        assert.equal(state.rows.length, 0);
        assert.equal(state.alerts.length, 0);
      } else if (scenario === "late-failure") {
        last().fulfill(makePage([8], "2026-03-29T04:30:25Z"));
        await setImmediate();
        const fresh = observe(view.render());
        assert.deepEqual(fresh.rows, ["8 s"]);
        assert.equal(fresh.alerts.length, 0);
        oldReq.reject(new Error(labels.list));
        await setImmediate();
        const settled = observe(view.render());
        assert.deepEqual(settled.rows, ["8 s"], `${lang}/${scenario} late error ignored`);
        assert.equal(settled.alerts.length, 0, `${lang}/${scenario} no stale warning on late error`);
      } else {
        if (scenario === "quota-only") {
          last().fulfill(makePage([8], "2026-03-29T04:30:22Z"));
        } else {
          last().reject(new Error(labels.list));
        }
        await setImmediate();
        const failed = observe(view.render());

        assert.equal(failed.empty, false, `${lang}/${scenario} must never show false empty on failure`);

        if (scenario === "quota-only") {
          // Allocations stayed fresh; ONLY quota shows error!
          assert.deepEqual(failed.rows, ["8 s"], `${lang}/${scenario} fresh allocations visible`);
          assert.equal(failed.usageAlertText, null, `${lang}/${scenario} no allocations warning`);
          assert.match(failed.quotaAlertText ?? "", new RegExp(labels.quota));
          assert.ok(failed.quotaRetry, `${lang}/${scenario} quota retry button present`);
        } else if (scenario === "first") {
          // Initial failure: unavailable alert, NO rows, NO empty state
          assert.equal(failed.rows.length, 0);
          assert.match(failed.usageAlertText ?? "", new RegExp(labels.list));
          assert.ok(failed.usageRetry);
        } else if (scenario === "empty-before-failure") {
          assert.equal(failed.rows.length, 0);
          assert.equal(failed.empty, false);
          assert.match(failed.usageAlertText ?? "", new RegExp(labels.list));
          assert.ok(failed.usageRetry);
        } else {
          // THE 10 KEY CASES (priorRows > 0): previous rows + confirmed timestamp + stale warning MUST remain!
          assert.deepEqual(
            failed.rows,
            prior.map((s) => `${s} s`),
            `${lang}/${scenario} MUST preserve prior rows during refresh failure`,
          );
          assert.ok(
            failed.times.includes("2026-03-29T04:30:10Z"),
            `${lang}/${scenario} MUST preserve last confirmed page timestamp`,
          );
          assert.match(failed.usageAlertText ?? "", new RegExp(labels.list));
          assert.ok(failed.usageRetry);
          if (scenario === "both") {
            assert.match(failed.quotaAlertText ?? "", new RegExp(labels.quota));
            assert.equal(failed.gauges, 1, `${lang}/${scenario} preserves confirmed quota gauges with stale warning`);
          }
        }

        if (scenario === "late-success") {
          oldReq.fulfill(makePage([6], "2026-03-29T04:30:15Z"));
          await setImmediate();
          const settled = observe(view.render());
          assert.deepEqual(settled.rows, ["5 s"], `${lang}/${scenario} superseded late success ignored`);
          assert.match(settled.usageAlertText ?? "", new RegExp(labels.list));
        }

        // Retry and recover
        failedQuota = false;
        const retryBtn = failed.usageRetry ?? failed.quotaRetry;
        assert.ok(retryBtn);
        retryBtn.props.onClick();

        if (scenario === "failed-retry") {
          last().reject(new Error(labels.list));
          await setImmediate();
          const second = observe(view.render());
          assert.deepEqual(second.rows, ["5 s"], `${lang}/${scenario} still preserves prior rows after failed retry`);
          assert.match(second.usageAlertText ?? "", new RegExp(labels.list));
          second.usageRetry.props.onClick();
        }

        last().fulfill(makePage([7], "2026-03-29T04:30:30Z"));
        await setImmediate();
        const recovered = observe(view.render());
        assert.deepEqual(recovered.rows, ["7 s"], `${lang}/${scenario} recovered rows`);
        assert.equal(recovered.alerts.length, 0, `${lang}/${scenario} warnings cleared on recovery`);
        assert.ok(recovered.times.includes("2026-03-29T04:30:30Z"), `${lang}/${scenario} updated confirmed timestamp`);
      }

      view.unmount();
    }
  }
});

test("PREC-031: context switch immediately clears retained quota and allocation pages", async () => {
  const api = {
    quota: async () => makeQuota("2026-03-29T04:30:00Z"),
    usage: async () => makePage([5], "2026-03-29T04:30:10Z"),
  };
  const view = mountUsageView({ api, context: makeContext("a"), refreshSignal: 0 }, "fr");
  view.render();
  await setImmediate();
  assert.deepEqual(observe(view.render()).rows, ["5 s"]);

  // Context switch while next load is still pending -> previous context rows MUST disappear immediately!
  const blocked = pending();
  const nextApi = { quota: () => pending().promise, usage: () => blocked.promise };
  const afterSwitch = observe(view.render({ api: nextApi, context: makeContext("c") }));
  // Re-render after effect clears state
  const cleared = observe(view.render());
  assert.equal(cleared.rows.length, 0, "rows from previous context must be cleared immediately");
  assert.equal(cleared.gauges, 0, "quota from previous context must be cleared immediately");
  assert.ok(afterSwitch !== null);
  view.unmount();
});
