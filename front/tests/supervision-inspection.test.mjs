import assert from "node:assert/strict";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { view } from "./dashboard-render.mjs";
import { principal } from "./human-fixtures.mjs";
import {
  adminContext, broker, brokersPage, fleetWorker, namedResource, resourcesPage,
  sessionId, sessionResource, workersPage,
} from "./supervision-fixtures.mjs";

for (const [source, initial, changed, gone, before, after] of [
  ["workers", workersPage([fleetWorker(1)]),
    workersPage([fleetWorker(2), fleetWorker(1, { state: "running" })]),
    workersPage([fleetWorker(2)]), "Reserved", "Running"],
  ["brokers", brokersPage([broker()]),
    brokersPage([broker({ state: "stale" })]),
    brokersPage([]), "Current lease", "Stale lease"],
  ["resources", resourcesPage([sessionResource(1)]),
    resourcesPage([namedResource("project", sessionId(1)), { ...sessionResource(1), revision: "4" }]),
    resourcesPage([namedResource("project", sessionId(1))]), "revisionLabel 1", "revisionLabel 4"],
]) {
  test(`supervision rebinds the inspected ${source} row by identity on refresh and closes it on removal`, async () => {
    let page = initial;
    const api = {
      workers: async () => workersPage([]), brokers: async () => brokersPage([]),
      resources: async () => resourcesPage([]), [source]: async () => page,
    };
    const props = { api, context: adminContext(), principal, refreshSignal: 0 };
    const draw = view("views/SupervisionView", "SupervisionView", props);
    const drawer = () => draw().find((p) => p.dataTestId === "supervision-inspection-drawer");
    const refresh = async (result) => {
      page = result;
      props.refreshSignal++;
      draw();
      await setImmediate();
    };
    draw();
    await setImmediate();
    draw().find((p) => p.onValueChange).onValueChange(source);
    draw().find((p) => p.children === "inspect").onClick();
    const first = drawer();
    assert.equal(first.open, true);
    assert.equal(first.summary.decisionLabel, before);
    await refresh(changed);
    assert.equal(drawer().summary.decisionLabel, after);
    assert.equal(drawer().summary.primaryRefId, first.summary.primaryRefId);
    await refresh(gone);
    assert.equal(drawer().open, false);
  });
}
