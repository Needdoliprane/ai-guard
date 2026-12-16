import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { dashboard, view } from "./dashboard-render.mjs";

test("RES-012: a timeout marks this page stale with its read time, another failure clears it, retry replaces it and transfers focus", async () => {
  const prior = "2026-03-29T04:30:00Z";
  const latest = "2026-03-29T04:40:00Z";
  let reads = 0;
  const draw = view(
    "views/UsageView",
    "UsageView",
    dashboard({
      quota: async () => {
        if (!reads) throw new Error("quota interrupted");
        return {
          evaluated_at: latest,
          max_timeout_seconds: "60",
          read_receipt: { request_id: "r1", audit_event_id: "a1" },
          quota: {},
        };
      },
      usage: async () => {
        reads++;
        if (reads === 2) throw new DOMException("timed out", "TimeoutError");
        if (reads === 3) throw new Error("unknown failure");
        return {
          evaluated_at: reads === 1 ? prior : latest,
          next_cursor: null,
          items: [
            {
              attempt_id: "example",
              duration_ns: reads === 1 ? "5000000000" : "7000000000",
              cpu_millicore_nanoseconds: "0",
              memory_byte_nanoseconds: "0",
              source: { runtime_kind: "podman" },
            },
          ],
        };
      },
    }),
  );

  function duration(label) {
    return draw().some((p) => Array.isArray(p.children) && p.children.join("") === label);
  }
  const timestamp = (id) => draw().find((p) => p["data-testid"] === id)?.dateTime;
  const retry = async () => {
    draw().find((p) => p.children === "retry").onClick();
    await setImmediate();
  };

  draw();
  await setImmediate();
  assert.ok(duration("5 s"));
  assert.equal(timestamp("allocation-read-at"), prior);
  assert.equal(timestamp("quota-read-at"), undefined);

  await retry();
  assert.ok(duration("5 s"), "the last page must stay visible after a recognized timeout");
  assert.ok(draw().some((p) => p.children?.[0] === "staleWarning"));
  assert.equal(timestamp("allocation-read-at"), prior);
  assert.equal(timestamp("quota-read-at"), latest);

  await retry();
  assert.equal(duration("5 s"), false, "non-timeout error must clear rows fail-closed");
  assert.equal(timestamp("allocation-read-at"), undefined);
  assert.equal(draw().some((p) => p.title === "noAllocationsTitle"), false);

  // Wire fake DOM refs to verify focus moves from Retry button to pagination nav on recovery.
  const els = draw();
  const navEl = els.find((p) => p["data-testid"] === "usage-pagination-nav");
  const retryEl = els.find((p) => p.children === "retry");
  let focusedNav = false;
  const fakeRetryNode = { ownerDocument: { activeElement: null } };
  fakeRetryNode.ownerDocument.activeElement = fakeRetryNode;
  retryEl.ref.current = fakeRetryNode;
  navEl.ref.current = {
    focus() {
      focusedNav = true;
    },
  };

  await retry();
  assert.ok(duration("7 s"));
  assert.equal(timestamp("allocation-read-at"), latest);
  assert.equal(timestamp("quota-read-at"), latest);
  assert.equal(draw().some((p) => p.role === "alert"), false);
  assert.equal(focusedNav, true, "focus must move from Retry button to pagination nav on success");
});
