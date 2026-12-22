import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { view } from "./dashboard-render.mjs";
import { principal } from "./human-fixtures.mjs";
import {
  adminContext, brokersPage, fleetWorker, resourcesPage, sessionResource, workersPage,
} from "./supervision-fixtures.mjs";

for (const [source, factory, item, cap] of [
  ["workers", workersPage, fleetWorker, 5],
  ["resources", resourcesPage, sessionResource, 3],
]) {
  const render = (read) => {
    const api = {
      workers: async () => workersPage([]), brokers: async () => brokersPage([]),
      resources: async () => resourcesPage([]), [source]: read,
    };
    const props = { api, context: adminContext(), principal, refreshSignal: 0 };
    const draw = view("views/SupervisionView", "SupervisionView", props);
    const more = () => draw().find(p => p["data-testid"] === "supervision-more-" + source);
    const loaded = () => draw().filter(p => p.children === "inspect").length;
    return { draw, more, loaded, props };
  };

  test(`${source} follows an empty page and retries its cursor without duplicating requests`, async () => {
    const calls = [];
    const { draw, more, loaded } = render(async (cursor, signal, limit) => {
      calls.push([cursor, limit]);
      if (calls.length === 2) throw new Error("Temporary outage");
      return cursor ? factory([item(1)]) : factory([], { has_more: true, next_cursor: "next-a" });
    });
    draw();
    await setImmediate();
    draw().find(p => p.onValueChange).onValueChange(source);
    assert.ok(more(), "a page can be empty without being the last one");
    const activate = more().onClick;
    activate();
    activate();
    await setImmediate();
    assert.ok(draw().some(p => p.role === "alert"));
    assert.equal(loaded(), 0);
    more().onClick();
    await setImmediate();
    assert.equal(loaded(), 1);
    assert.equal(more(), undefined);
    assert.deepEqual(calls, [[null, 100], ["next-a", 100], ["next-a", 100]]);
    assert.ok(!draw().some(p => p.role === "alert"));
  });

  test(`${source} discards a late page and releases the pending button on refresh`, async () => {
    let finish;
    let first = true;
    const { draw, more, loaded, props } = render(async cursor => {
      if (!cursor) return factory([item(1)], {has_more: true, next_cursor: "next-a"});
      if (!first) return factory([item(2)]);
      first = false;
      return new Promise(resolve => { finish = resolve; });
    });
    draw();
    await setImmediate();
    draw().find(p => p.onValueChange).onValueChange(source);
    assert.ok(more(), "a continuation must exist before testing cancellation");
    more().onClick();
    assert.equal(more()["aria-disabled"], true);
    props.refreshSignal++;
    draw();
    await setImmediate();
    finish(factory([item(3), item(4)]));
    await setImmediate();
    assert.equal(loaded(), 1);
    more().onClick();
    await setImmediate();
    assert.equal(loaded(), 2);
    assert.equal(more(), undefined);
  });

  test(`${source} traverses 100-row pages up to its cap and refreshes the entire window`, async () => {
    const calls = [];
    const { draw, more, loaded, props } = render(async cursor => {
      calls.push(cursor);
      const n = cursor ? Number(cursor.slice(1)) : 0;
      const rows = Array.from({length: 100}, (_, i) => item(n * 100 + i + 1));
      if (n === 1) rows[0] = item(100);
      return factory(rows, { has_more: true, next_cursor: "p" + (n + 1) });
    });
    draw();
    await setImmediate();
    draw().find(p => p.onValueChange).onValueChange(source);
    assert.equal(loaded(), 100);
    for (let n = 1; n < cap; n++) {
      assert.ok(more(), "visible continuation is required after 100 rows");
      more().onClick();
      await setImmediate();
      assert.equal(loaded(), (n + 1) * 100 - 1);
    }
    assert.equal(more(), undefined);
    const expected = Array.from({length: cap}, (_, i) => i ? "p" + i : null);
    assert.deepEqual(calls, expected);
    props.refreshSignal++;
    draw();
    await setImmediate();
    assert.deepEqual(calls, [...expected, ...expected]);
    assert.equal(loaded(), cap * 100 - 1);
  });
}

for (const [source, factory, item] of [
  ["workers", workersPage, fleetWorker], ["resources", resourcesPage, sessionResource],
]) {
  test(`${source} refreshes the inspected row when a later page overlaps it`, async () => {
    let finish;
    const api = {
      workers: async () => workersPage([]), brokers: async () => brokersPage([]),
      resources: async () => resourcesPage([]),
      [source]: async cursor => cursor ? new Promise(resolve => { finish = resolve; })
        : factory([{ ...item(1), revision: "17" }], { has_more: true, next_cursor: "next-a" }),
    };
    const draw = view("views/SupervisionView", "SupervisionView",
      { api, context: adminContext(), principal, refreshSignal: 0 });
    const drawer = () => draw().find(p => p.dataTestId === "supervision-inspection-drawer");
    draw();
    await setImmediate();
    draw().find(p => p.onValueChange).onValueChange(source);
    draw().find(p => p["data-testid"] === "supervision-more-" + source).onClick();
    draw().find(p => p.children === "inspect").onClick();
    const id = drawer().summary.primaryRefId;
    assert.equal(drawer().rawJson.revision, "17");
    finish(factory([item(2), { ...item(1), revision: "18" }]));
    await setImmediate();
    assert.equal(drawer().summary.primaryRefId, id);
    assert.equal(drawer().rawJson.revision, "18");
    assert.equal(draw().filter(p => p.children === "inspect").length, 2);
  });
}
