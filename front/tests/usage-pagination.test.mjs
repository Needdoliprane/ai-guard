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
  assert.ok(start >= 0 && end > start, "MESSAGES block present in i18n/index.tsx");
  const expr = src.slice(start + "const MESSAGES =".length, end + 1);
  return compileFunction(`return (${expr});`, [])();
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
      out.push({ type: node.type, props: node.props });
      collect(node.props.action, out);
      collect(node.props.children, out);
    }
  }

  let lastNodes = [];
  function render(nextProps) {
    if (nextProps) props = { ...props, ...nextProps };
    cursorIdx = 0;
    const tree = exportsObj.UsageView(props);
    lastNodes = [];
    collect(tree, lastNodes);
    for (const eff of pendingEffects.splice(0)) {
      const prev = effectEntries[eff.k];
      if (prev?.cleanup) prev.cleanup();
      const cleanup = eff.fn();
      effectEntries[eff.k] = { deps: eff.deps, cleanup: typeof cleanup === "function" ? cleanup : null };
    }
    return lastNodes;
  }

  function unmount() {
    for (const entry of effectEntries) {
      if (entry?.cleanup) entry.cleanup();
    }
  }

  return { render, unmount, exportsObj, get nodes() { return lastNodes; } };
}

function makeRow(index) {
  const sec = index + 1;
  const durationNs = BigInt(sec) * 1_000_000_000n;
  const mem = 64n << 20n;
  return {
    attempt_id: `00000000-0000-4000-8000-${String(sec).padStart(12, "0")}`,
    worker_id: "00000000-0000-4000-8000-000000000001",
    terminal_observation_id: `obs-${sec}`,
    started_at: "2026-03-29T04:29:00Z",
    finished_at: new Date(Date.parse("2026-03-29T04:29:00Z") + sec * 1000).toISOString(),
    duration_ns: String(durationNs),
    cpu_millicore_nanoseconds: String(100n * durationNs),
    memory_byte_nanoseconds: String(mem * durationNs),
    method_version: 1,
    billable: false,
    source: {
      authority_id: "example",
      runtime_kind: "docker",
      container_id: `ctr-${sec}`,
      spec_hash: "a".repeat(64),
      provenance: "observed",
    },
  };
}

function makeQuota() {
  return {
    evaluated_at: "2026-03-29T04:30:00Z",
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
      received_at: "2026-03-29T04:30:00Z",
    },
  };
}

function makeContext() {
  return {
    id: "a".repeat(64),
    authorization_version: "b".repeat(64),
    operations: [
      { operation: "quota_read", permission: "granted", availability: "available" },
      { operation: "usage_read", permission: "granted", availability: "available" },
    ],
  };
}

function extractRowDurations(nodes) {
  return nodes
    .filter((n) => n.type === "tr" && n.props.children && Array.isArray(n.props.children))
    .filter((n) => n.props.children[0]?.type === "td")
    .map((n) => {
      const td = n.props.children[2];
      const parts = Array.isArray(td.props.children) ? td.props.children.join("") : String(td.props.children);
      return Number(parts.trim().split(" ")[0]);
    });
}

function extractRowNumbers(nodes) {
  return nodes
    .filter((n) => n.type === "tr" && n.props.children && Array.isArray(n.props.children))
    .filter((n) => n.props.children[0]?.type === "td")
    .map((n) => String(n.props.children[0].props.children));
}

test("PREC-024: App.tsx owns usageNavigation above UsageView and resets it on logout/context change", () => {
  const app = readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  assert.match(app, /useState<UsageNavigationState>\(INITIAL_USAGE_NAVIGATION\)/, "App.tsx must own usageNavigation state");
  assert.match(app, /<UsageView[\s\S]*navigation=\{usageNavigation\}[\s\S]*onNavigationChange=\{setUsageNavigation\}/, "App.tsx must pass usageNavigation and setter to UsageView");
  const resets = app.match(/setUsageNavigation\(INITIAL_USAGE_NAVIGATION\)/g) ?? [];
  assert.ok(resets.length >= 4, `App.tsx must reset usageNavigation on teardown/connect/invalidation/context switch/signout (found ${resets.length})`);
});

test("PREC-024: pagination supports 1/10/25/50 sizes, 49/50/51 and 103 rows, leave/return on page 3, errors & superseded responses (FR + EN)", async () => {
  for (const locale of ["fr", "en"]) {
    // 1. 49 / 50 / 51 rows: row #51 is reachable on page 2
    for (const total of [49, 50, 51]) {
      const samples = Array.from({ length: total }, (_, i) => makeRow(i));
      const offsets = new Map([[null, 0]]);
      let navState = { limit: 50, cursors: [null] };
      const api = {
        quota: async () => makeQuota(),
        usage: async (cursor, _signal, limit) => {
          const offset = offsets.get(cursor);
          assert.notEqual(offset, undefined);
          const end = offset + limit;
          const items = samples.slice(offset, end);
          const next = end >= samples.length ? null : String(1000 + end).padStart(32, "a");
          if (next) offsets.set(next, end);
          return {
            evaluated_at: "2026-03-29T04:30:01Z",
            items,
            has_more: next !== null,
            next_cursor: next,
            read_receipt: makeQuota().read_receipt,
          };
        },
      };
      const mounted = mountUsageView(
        {
          api,
          context: makeContext(),
          refreshSignal: 0,
          navigation: navState,
          onNavigationChange: (next) => {
            navState = next;
          },
        },
        locale,
      );
      mounted.render();
      await setImmediate();
      let nodes = mounted.render({ navigation: navState });
      const nextBtn = nodes.find((n) => n.props["data-testid"] === "usage-page-next");
      assert.ok(nextBtn, "Next button must be rendered");
      if (total <= 50) {
        assert.equal(Boolean(nextBtn.props["aria-disabled"]), true);
        assert.equal(nextBtn.props.disabled, undefined);
        assert.equal(extractRowDurations(nodes).length, total);
      } else {
        assert.equal(Boolean(nextBtn.props["aria-disabled"]), false);
        assert.equal(nextBtn.props.disabled, undefined);
        assert.equal(extractRowDurations(nodes).length, 50);
        nextBtn.props.onClick();
        await setImmediate();
        nodes = mounted.render({ navigation: navState });
        assert.deepEqual(extractRowDurations(nodes), [51]);
        const row = nodes.find(n => n.type === "tr" && n.props.children?.[0]?.type === "td");
        const cpu = row.props.children[3].props.children.join("");
        assert.equal(
          cpu.replace(/\s+/gu, " "),
          locale === "fr" ? "5 100 mCPU·s" : "5,100 mCPU·s",
          "FIAB-1175 / T5-15: 100 mCPU for 51 seconds",
        );
        assert.match(extractRowNumbers(nodes)[0], /#51\b/);
      }
      mounted.unmount();
    }

    // 2. 103 rows: sizes 1/10/25/50, First/Prev/Next, page 3 (101..103), leave & return, error & superseded response
    const samples = Array.from({ length: 103 }, (_, i) => makeRow(i));
    const offsets = new Map([[null, 0]]);
    const calls = [];
    let failNext = false;
    let deferredNext = null;
    const api = {
      quota: async () => makeQuota(),
      usage: async (cursor, signal, limit) => {
        const offset = offsets.get(cursor);
        assert.notEqual(offset, undefined, `unexpected cursor ${String(cursor)}`);
        calls.push({ offset, limit });
        if (deferredNext) {
          const holder = deferredNext;
          deferredNext = null;
          return new Promise((resolve, reject) => {
            holder.resolve = resolve;
            holder.reject = reject;
            holder.signal = signal;
          });
        }
        if (failNext) throw new Error("Brief read failure");
        const end = offset + limit;
        const items = samples.slice(offset, end);
        const next = end >= samples.length ? null : String(2000 + end).padStart(32, "b");
        if (next) offsets.set(next, end);
        return {
          evaluated_at: `2026-03-29T04:31:${String(Math.min(59, calls.length)).padStart(2, "0")}Z`,
          items,
          has_more: next !== null,
          next_cursor: next,
          read_receipt: makeQuota().read_receipt,
        };
      },
    };

    let navState = { limit: 50, cursors: [null] };
    const onNav = (next) => {
      // Navigation owner MUST store ONLY { limit, cursors }, never cached pages!
      assert.deepEqual(Object.keys(next).sort(), ["cursors", "limit"]);
      navState = next;
    };

    let mounted = mountUsageView(
      { api, context: makeContext(), refreshSignal: 0, navigation: navState, onNavigationChange: onNav },
      locale,
    );
    mounted.render();
    await setImmediate();
    let nodes = mounted.render({ navigation: navState });

    const selectEl = () => nodes.find((n) => n.props["data-testid"] === "usage-page-size");
    const firstBtn = () => nodes.find((n) => n.props["data-testid"] === "usage-page-first");
    const prevBtn = () => nodes.find((n) => n.props["data-testid"] === "usage-page-prev");
    const nextBtn = () => nodes.find((n) => n.props["data-testid"] === "usage-page-next");
    const pageLabel = () => nodes.find((n) => n.props["data-testid"] === "usage-page-indicator");

    // Verify all 4 sizes 1, 10, 25, 50 and navigation cycle
    for (const limit of [50, 25, 10, 1]) {
      if (limit !== 50) {
        selectEl().props.onChange({ target: { value: String(limit) } });
        await setImmediate();
        nodes = mounted.render({ navigation: navState });
      }
      assert.equal(navState.limit, limit);
      assert.equal(navState.cursors.length, 1);
      assert.deepEqual(extractRowDurations(nodes), Array.from({ length: limit }, (_, i) => i + 1));

      nextBtn().props.onClick();
      await setImmediate();
      nodes = mounted.render({ navigation: navState });
      assert.deepEqual(extractRowDurations(nodes), Array.from({ length: limit }, (_, i) => limit + i + 1));

      prevBtn().props.onClick();
      await setImmediate();
      nodes = mounted.render({ navigation: navState });
      assert.deepEqual(extractRowDurations(nodes), Array.from({ length: limit }, (_, i) => i + 1));
    }

    // Reset back to 50 -> page 1
    selectEl().props.onChange({ target: { value: "50" } });
    await setImmediate();
    nodes = mounted.render({ navigation: navState });
    assert.equal(navState.cursors.length, 1);
    assert.deepEqual(extractRowDurations(nodes), Array.from({ length: 50 }, (_, i) => i + 1));

    // Navigate to page 2 fails -> previous confirmed position (Page 1) is preserved, never labeled Page 2!
    failNext = true;
    nextBtn().props.onClick();
    await setImmediate();
    nodes = mounted.render({ navigation: navState });
    assert.equal(navState.cursors.length, 1, "failed navigation must preserve previous confirmed position");
    assert.match(String(pageLabel().props.children.join ? pageLabel().props.children.join("") : pageLabel().props.children), /1/);
    const alertBtn = nodes.find((n) => n.props["data-testid"] === "usage-allocations-retry");
    assert.ok(alertBtn, "Retry button must appear on failed page navigation");

    // Retry succeeds -> lands on page 2 (51..100)
    failNext = false;
    alertBtn.props.onClick();
    await setImmediate();
    nodes = mounted.render({ navigation: navState });
    assert.equal(navState.cursors.length, 2);
    assert.deepEqual(extractRowDurations(nodes), Array.from({ length: 50 }, (_, i) => 51 + i));

    // Advance to page 3 (101..103)
    nextBtn().props.onClick();
    await setImmediate();
    nodes = mounted.render({ navigation: navState });
    assert.equal(navState.cursors.length, 3);
    assert.deepEqual(extractRowDurations(nodes), [101, 102, 103]);
    assert.deepEqual(
      extractRowNumbers(nodes).map((s) => s.replace(/^.*#/, "#")),
      ["#101", "#102", "#103"],
    );
    assert.equal(Boolean(nextBtn().props["aria-disabled"]), true, "Next must be aria-disabled on last page");

    // Leave UsageView (unmount) and return (remount with navigation owner state) -> MUST restore page 3 (101..103)!
    mounted.unmount();
    mounted = mountUsageView(
      { api, context: makeContext(), refreshSignal: 0, navigation: navState, onNavigationChange: onNav },
      locale,
    );
    mounted.render();
    await setImmediate();
    nodes = mounted.render({ navigation: navState });
    assert.equal(navState.cursors.length, 3);
    assert.deepEqual(extractRowDurations(nodes), [101, 102, 103]);
    assert.equal(Boolean(firstBtn().props["aria-disabled"]), false);
    assert.equal(Boolean(prevBtn().props["aria-disabled"]), false);
    assert.equal(Boolean(nextBtn().props["aria-disabled"]), true);

    // Late/superseded response: trigger First page (deferred), then before it settles trigger Previous page
    const slowFirst = {};
    deferredNext = slowFirst;
    firstBtn().props.onClick();
    const beforeRefresh = calls.length;
    nodes = mounted.render({ navigation: navState });
    assert.equal(calls.length, beforeRefresh, "render alone must not repeat the read");
    assert.equal(Boolean(prevBtn().props["aria-disabled"]), true, "controls must be aria-disabled while busy");
    assert.equal(prevBtn().props.disabled, undefined, "controls must stay focusable (no HTML disabled)");
    // Now trigger a refresh/new navigation by resolving slowFirst AFTER a newer load via refreshSignal
    mounted.render({ navigation: navState, refreshSignal: 1 });
    assert.equal(calls.length, beforeRefresh + 1, "an explicit refresh must start one page read");
    await setImmediate();
    assert.equal(slowFirst.signal.aborted, true, "superseded navigation request must be aborted");
    // Even if slowFirst resolves late with page 1 items, it MUST be ignored and page 3 stays displayed!
    slowFirst.resolve({
      evaluated_at: "2026-03-29T04:20:00Z",
      items: samples.slice(0, 50),
      has_more: true,
      next_cursor: "c".repeat(32),
      read_receipt: makeQuota().read_receipt,
    });
    await setImmediate();
    nodes = mounted.render({ navigation: navState });
    assert.equal(navState.cursors.length, 3);
    assert.deepEqual(extractRowDurations(nodes), [101, 102, 103]);

    prevBtn().props.onClick();
    await setImmediate();
    nodes = mounted.render({ navigation: navState });
    assert.equal(navState.cursors.length, 2, "FIAB-1418 / T7-25: previous page after returning to page three");
    assert.deepEqual(extractRowDurations(nodes), Array.from({ length: 50 }, (_, i) => 51 + i));

    mounted.unmount();
  }
});
