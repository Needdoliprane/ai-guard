import assert from "node:assert/strict";
import { test } from "node:test";
import { dashboard } from "./dashboard-render.mjs";
import { shallowView, textOf } from "./r2-view-harness.mjs";

const quotaClock = "2026-03-29T04:30:01Z";
const pageClock = "2026-03-29T04:30:03Z";
const receipt = (at, id) => ({request_id:id, audit_event_id:"batch-"+id, received_at:at});
const quota = {max_timeout_seconds:"1800", quota:{}, evaluated_at:quotaClock, read_receipt:receipt(quotaClock,"quota")};
const page = {items:[], next_cursor:null, evaluated_at:pageClock, read_receipt:receipt(pageClock,"measure")};
const success = null;
const samples = [
  ["quota blank", new Error("   "), new Error("  Delta  "), "Delta"],
  ["quota no reason", undefined, new Error("  Delta  "), "Delta"],
  ["page blank", new Error(" Alpha "), new Error(" "), "Alpha"],
  ["same", new Error(" Alpha "), new Error("Alpha  "), "Alpha"],
  ["separate", new Error(" Alpha "), new Error(" Delta "), "Quota · Alpha / Allocations · Delta"],
  ["neither", new Error(" "), false, null],
  ["page only", success, new Error(" Delta "), "Delta"],
  ["quota only", new Error(" Alpha "), success, "Alpha"],
];
for (const locale of ["fr", "en"]) {
  for (const order of ["quota", "page"]) {
    for (const [label, q, p, expected] of samples) {
      test("parallel diagnostics " + locale + " " + order + " " + label, async () => {
        const first = {quota:Promise.withResolvers(), page:Promise.withResolvers()};
        const calls = {quota:0, page:0};
        const api = {
          quota:async () => ++calls.quota === 1 ? first.quota.promise : quota,
          usage:async () => ++calls.page === 1 ? first.page.promise : page,
        };
        const screen = shallowView("views/UsageView", "UsageView", dashboard(api), locale);
        const get = (nodes, id) => nodes.find(x => x["data-testid"] === id);
        try {
          screen.render();
          const send = (kind) => {
            const reason = kind === "quota" ? q : p;
            if (reason === success) first[kind].resolve(kind === "quota" ? quota : page);
            else first[kind].reject(reason);
          };
          send(order);
          const partial = await screen.settle();
          assert.equal(get(partial,"usage-error-banner"), undefined);
          assert.equal(get(partial,"quota-read-at")?.dateTime,
            order === "quota" && q === success ? quotaClock : undefined);
          assert.equal(get(partial,"allocation-read-at")?.dateTime,
            order === "page" && p === success ? pageClock : undefined);
          send(order === "quota" ? "page" : "quota");
          const settled = await screen.settle();
          const banner = get(settled,"usage-error-banner");
          assert.equal(banner?.role, "alert");
          const message = textOf(banner.props?.children ?? banner.children);
          const retry = get(settled,"usage-allocations-retry");
          assert.equal(message, (expected ?? screen.t("unavailable")) + textOf(retry), label);
          assert.equal(get(settled,"quota-read-at")?.dateTime, q === success ? quotaClock : undefined);
          assert.equal(get(settled,"allocation-read-at")?.dateTime, p === success ? pageClock : undefined);
          assert.deepEqual(calls, {quota:1,page:1});
          retry.onClick();
          const inFlight = screen.render();
          assert.equal(get(inFlight,"usage-error-banner").role, "status");
          get(inFlight,"usage-allocations-retry").onClick();
          const restored = await screen.settle();
          assert.deepEqual(calls, {quota:2,page:2});
          assert.equal(get(restored,"usage-error-banner"), undefined);
          assert.equal(get(restored,"usage-allocations-retry"), undefined);
          assert.equal(get(restored,"quota-read-at").dateTime, quotaClock);
          assert.equal(get(restored,"allocation-read-at").dateTime, pageClock);
          assert.equal(restored.filter(n=>n.entries?.some(e=>e.value === "measure")).length,1);
        } finally { screen.close(); }
      });
    }
  }
}
