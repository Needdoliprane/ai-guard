import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("RES-011: the next allocation page is committed only on success, double-click fetches once, and return reloads it", async () => {
  const calls = [];
  let navigation;
  let fail = true;
  const api = {
    quota: async () => null,
    usage: async (cursor, _signal, limit) => {
      calls.push([cursor, limit]);
      if (cursor && fail) throw new Error("interrupted");
      const items = Array.from({ length: cursor ? 1 : 50 }, (_, i) => ({
        attempt_id: String(i),
        duration_ns: cursor ? "51000000000" : "1000000000",
        cpu_millicore_nanoseconds: "0",
        memory_byte_nanoseconds: "0",
        source: { runtime_kind: "podman" },
      }));
      return {
        items,
        next_cursor: cursor ? null : "a".repeat(32),
        evaluated_at: "2026-03-29T04:30:00Z",
      };
    },
  };
  const open = () =>
    view("views/UsageView", "UsageView", {
      ...dashboard(api),
      navigation,
      onNavigationChange: (value) => {
        navigation = value;
      },
    });
  const render = open();
  render();
  await setImmediate();
  const next = render().find((p) => p.children === "next");
  assert.ok(next, "missing next allocation page");
  assert.equal(next.disabled, undefined, "pagination button must use aria-disabled, never HTML disabled");
  next.onClick();
  next.onClick();
  await setImmediate();
  assert.equal(calls.length, 2, "double-click on Next must issue a single fetch");
  assert.deepEqual(navigation, { limit: 50, cursors: [null] });
  fail = false;
  render().find((p) => p.children === "retry").onClick();
  await setImmediate();
  assert.deepEqual(navigation.cursors, [null, "a".repeat(32)]);
  const reopened = open();
  reopened();
  await setImmediate();
  assert.deepEqual(calls, [[null, 50], ...Array(3).fill(["a".repeat(32), 50])]);
  assert.ok(reopened().some((p) => Array.isArray(p.children) && p.children.join("") === "51 s"));
});
