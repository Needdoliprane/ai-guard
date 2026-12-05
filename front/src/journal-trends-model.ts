import { HumanContractError, authorizationVersion, object, opaque, uuid, type ReadReceipt } from "./human-model.ts";
import { parseRfc3339Nanoseconds } from "./summary-model.ts";

export const TREND_WINDOWS = {
  "1h": { label: "1 heure", buckets: 12, minutes: 5 },
  "6h": { label: "6 heures", buckets: 12, minutes: 30 },
  "24h": { label: "24 heures", buckets: 24, minutes: 60 },
  "7d": { label: "7 jours", buckets: 7, minutes: 1440 },
} as const;
export type TrendWindow = keyof typeof TREND_WINDOWS;
export const OUTCOMES = ["allow", "deny", "review", "unspecified"] as const;
export type TrendCounts = Record<typeof OUTCOMES[number], number>;
export type TrendBucket = { start_at: string; end_at: string } & (
  { coverage: "complete"; counts: TrendCounts } | { coverage: "indeterminate"; counts: null }
);
export interface JournalTrends {
  context_id: string; authorization_version: string; window: TrendWindow; evaluated_at: string;
  buckets: TrendBucket[]; read_receipt: ReadReceipt;
}

function check(condition: unknown): asserts condition { if (!condition) throw new HumanContractError(); }

function fields(value: unknown, keys: readonly string[]): asserts value is Record<string, unknown> {
  check(object(value) && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key)));
}

export function trendsUrl(window: TrendWindow) {
  check(Object.hasOwn(TREND_WINDOWS, window));
  return `/api/v1/human/journal/trends?window=${window}`;
}

export function parseJournalTrends(raw: unknown, window: TrendWindow): JournalTrends {
  fields(raw, ["version", "context_id", "authorization_version", "window", "evaluated_at", "time_basis", "buckets", "read_receipt"]);
  check(raw.version === 1 && opaque(raw.context_id) && authorizationVersion(raw.authorization_version) &&
    raw.window === window && Object.hasOwn(TREND_WINDOWS, window) && raw.time_basis === "received_at_utc" && typeof raw.evaluated_at === "string");
  const until = parseRfc3339Nanoseconds(raw.evaluated_at);
  const spec = TREND_WINDOWS[window];
  check(until !== null && Array.isArray(raw.buckets) && raw.buckets.length === spec.buckets);
  const interval = BigInt(spec.minutes) * 60_000_000_000n;
  const start = until - interval * BigInt(spec.buckets);
  const buckets = raw.buckets.map((bucket: unknown, i: number): TrendBucket => {
    fields(bucket, ["start_at", "end_at", "coverage", "counts"]);
    const expected = start + BigInt(i) * interval;
    check(typeof bucket.start_at === "string" && typeof bucket.end_at === "string" &&
      parseRfc3339Nanoseconds(bucket.start_at) === expected && parseRfc3339Nanoseconds(bucket.end_at) === expected + interval);
    const period = { start_at: bucket.start_at, end_at: bucket.end_at };
    if (bucket.coverage === "indeterminate") {
      check(bucket.counts === null);
      return { ...period, coverage: "indeterminate", counts: null };
    }
    const counts = bucket.counts;
    fields(counts, OUTCOMES);
    check(bucket.coverage === "complete");
    for (const key of OUTCOMES) {
      const n = counts[key];
      check(typeof n === "number" && Number.isSafeInteger(n) && n >= 0 && n <= 4096);
    }
    const exact = counts as TrendCounts;
    check(OUTCOMES.reduce((sum, key) => sum + exact[key], 0) <= 4096);
    return { ...period, coverage: "complete", counts: exact };
  });
  const receipt = raw.read_receipt;
  fields(receipt, ["request_id", "audit_event_id", "received_at"]);
  check(uuid(receipt.request_id) && uuid(receipt.audit_event_id) && typeof receipt.received_at === "string" && parseRfc3339Nanoseconds(receipt.received_at) !== null);
  return { context_id: raw.context_id, authorization_version: raw.authorization_version, window, evaluated_at: raw.evaluated_at,
    buckets, read_receipt: { request_id: receipt.request_id, audit_event_id: receipt.audit_event_id, received_at: receipt.received_at } };
}
