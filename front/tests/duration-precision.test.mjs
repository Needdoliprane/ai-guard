import assert from "node:assert/strict";
import { test } from "node:test";
import { formatDurationSeconds } from "../src/human-display.ts";

test("hour-long quota timeouts retain the remaining seconds in both languages", () => {
  for (const [seconds, fr, en] of [
    [3600, "1 h", "1h"],
    [3601, "1 h 1 s", "1h 1s"],
    [3659, "1 h 59 s", "1h 59s"],
    [3660, "1 h 1 min", "1h 1m"],
    [3661, "1 h 1 min 1 s", "1h 1m 1s"],
    [86399, "23 h 59 min 59 s", "23h 59m 59s"],
  ]) {
    assert.equal(formatDurationSeconds(seconds, "fr"), fr);
    assert.equal(formatDurationSeconds(seconds, "en"), en);
  }
});
