import assert from "node:assert/strict";
import { test } from "node:test";
import { parseHumanSummary, parseRfc3339Nanoseconds as instant } from "../src/summary-model.ts";

test("the nanoseconds immediately around the epoch survive positive and negative offsets", () => {
  for (const [timestamp, expected] of [
    ["1969-12-31T18:59:59.999999999-05:00", -1n],
    ["1969-12-31T23:30:00-00:30", 0n],
    ["1970-01-01T05:30:00.000000001+05:30", 1n],
    ["1970-01-01T00:00:00.1Z", 100_000_000n],
  ]) assert.equal(instant(timestamp), expected, timestamp);
  const early = instant("2026-10-25T02:25:00.010000007+02:00");
  const late = instant("2026-10-25T02:25:00.010000007+01:00");
  assert.equal(late - early, 3_600_000_000_000n);
});

test("century boundaries follow Gregorian leap days without normalizing impossible dates", () => {
  for (const year of [1900, 2100]) assert.equal(instant(year + "-02-29T00:00:00Z"), null);
  for (const year of [2000, 2024, 2400]) {
    const end = instant(year + "-02-29T23:59:59.999999999Z");
    assert.equal(instant(year + "-03-01T00:00:00Z") - end, 1n);
  }
  for (const raw of ["2026-00-01", "2026-13-01", "2026-04-00", "2026-04-31"]) {
    assert.equal(instant(raw + "T12:00:00Z"), null);
  }
});

test("summary windows reject malformed clock fields and offset minutes", () => {
  for (const raw of ["24:00:00Z", "00:60:00Z", "00:00:61Z", "01:00:00+24:00",
    "01:00:00-01:60", "01:00:00.1234567890Z", "01:00:00"]) {
    assert.equal(instant("2026-12-01T" + raw), null, raw);
  }
  for (const raw of [null, 0, "0".repeat(65)]) assert.equal(instant(raw), null);
});


test("an autumn clock change is a 24-hour interval only when the UTC bounds agree", () => {
  const anchors = { contextId: "c".repeat(64), authorizationVersion: "a".repeat(64) };
  const to = "2026-10-26T01:25:00.010000007+01:00";
  const stamp = "2026-10-26T00:25:00.010000007Z";
  const none = { status: "not_granted" };
  const read = (from, window = "24h") => parseHumanSummary({
    version: 1, context_id: anchors.contextId, authorization_version: anchors.authorizationVersion,
    mode: "personal", evaluated_at: to, period: {window, from, to}, consistency: "transaction_snapshot",
    sections: {resources: none, decisions: none, workers: none, brokers: none, quota: none,
      usage: none, attention: none, memberships: none},
    read_receipt: {request_id: "00000000-0000-4000-8000-000000000001",
      audit_event_id: "00000000-0000-4000-8000-000000000002", received_at: stamp},
  }, anchors);
  const from = "2026-10-25T02:25:00.010000007+02:00";
  assert.deepEqual(read(from).period, {window: "24h", from, to});
  assert.throws(() => read("2026-10-25T01:25:00.010000007+02:00"), /Contrat/);
  assert.throws(() => read("2026-10-25T02:25:00.010000007+02:60"), /Contrat/);
  assert.throws(() => read(null), /Contrat/);
  assert.throws(() => read(from, "1d"), /Contrat/);
});
