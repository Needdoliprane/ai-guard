import assert from "node:assert/strict";
import { test } from "node:test";
import { overviewVerdicts } from "../src/overview-verdicts.ts";

function journal(window, complete = true) {
  return {
    period: { window },
    sections: { decisions: {
      status: "ready",
      data: { complete, by_outcome: { allow: "31", deny: "4", review: "2" } },
    } },
  };
}

const week = { window: "7d", verdicts: { allow: 5, deny: 1, require_approval: 2 } };

test("30 days shows the full journal counts instead of one week of telemetry", () => {
  assert.deepEqual(overviewVerdicts("30d", journal("30d"), week),
    { allow: 31, deny: 4, review: 2, requireApproval: 0 });
});

test("one hour without telemetry and partial or missing data are unavailable, never zero", () => {
  assert.equal(overviewVerdicts("1h", journal("24h"), null), null);
  assert.equal(overviewVerdicts("30d", journal("30d", false), week), null);
  assert.equal(overviewVerdicts("24h", null, null), null);
  assert.equal(overviewVerdicts("24h", journal("7d"), week), null);
});

test("matching telemetry wins, including an observed zero", () => {
  assert.deepEqual(overviewVerdicts("7d", journal("7d"), week), { allow: 5, deny: 1, requireApproval: 2 });
  const hour = { window: "1h", verdicts: { allow: 0, deny: 0, require_approval: 0 } };
  assert.deepEqual(overviewVerdicts("1h", journal("24h"), hour), { allow: 0, deny: 0, requireApproval: 0 });
});
