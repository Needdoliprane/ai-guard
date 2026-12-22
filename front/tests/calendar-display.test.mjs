import assert from "node:assert/strict";
import { test } from "node:test";
import { formatRelativeTime } from "../src/human-display.ts";

test("relative days match the date in the local tooltip", () => {
  const local = (day, hour, minute) => new Date(2026, 11, day, hour, minute).getTime();
  const now = local(10, 23, 56);
  for (const [day, expectedFr, expectedEn] of [[10, "aujourd’hui", "today"], [9, "hier", "yesterday"]]) {
    const stamp = new Date(local(day, 0, 1)).toISOString();
    assert.equal(formatRelativeTime(stamp, "fr", now).relative, expectedFr);
    assert.equal(formatRelativeTime(stamp, "en", now).relative, expectedEn);
    const expectedTime = new Date(stamp).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "long" });
    assert.equal(formatRelativeTime(stamp, "en", now).exact, expectedTime, "FIAB-1274 / M6-07: timestamp of the sample");
  }
});

test("FIAB-1273: calendar days use the offset of each timestamp on a 25-hour day", () => {
  const saved = process.env.TZ;
  try {
    process.env.TZ = "Europe/Paris";
    const before = "2026-10-25T00:01:00+02:00";
    const after = Date.parse("2026-10-26T00:06:00+01:00");
    assert.equal(formatRelativeTime(before, "fr", after).relative, "hier", "FIAB-1273 / M6-06: previous calendar day across DST");
    assert.equal(formatRelativeTime(before, "en", after).relative, "yesterday");
  } finally {
    if (saved === undefined) delete process.env.TZ;
    else process.env.TZ = saved;
  }
});
