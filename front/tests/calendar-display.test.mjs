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
  }
});
