// Closed validator for the native owned broker registry wire profile (`human_broker_registry_owned_v1`).
// Validates every field, instant and checkpoint before exposing rows; never infers runtime facts.
import { HumanContractError, OWNED_BROKER_PROFILE, authorizationVersion, brokerAuthorityId, brokerRevision, brokerUuid, object, opaque, pageLimit } from "./human-model.ts";
import type { HumanBroker, HumanBrokerPage, HumanOwnedBrokerCheckpoint } from "./human-model.ts";
import { formatDate } from "./format.ts";

export { OWNED_BROKER_PROFILE };
export const OWNED_BROKER_PAGE_BYTES = 256 * 1024;
const cursorPattern = /^[0-9a-f]{1082}$/;
function requireContract(condition: unknown): asserts condition { if (!condition) throw new HumanContractError(); }
function closed(value: unknown, fields: readonly string[]): asserts value is Record<string, unknown> {
  requireContract(object(value) && Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key)));
}
/** RFC3339 dates emitted by the registry are bounded and strictly after the Unix epoch. */
function instant(value: unknown): { seconds: bigint; nanoseconds: bigint } | null {
  if (typeof value !== "string" || value.length > 64) return null;
  const parts = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$/i.exec(value);
  if (!parts) return null;
  const [, year, month, day, hour, minute, second, fraction = "", zone] = parts;
  if (!zone) return null;
  const y = Number(year); const m = Number(month); const d = Number(day);
  const days = [31, y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (m < 1 || m > 12 || d < 1 || d > days[m - 1]! || Number(hour) > 23 || Number(minute) > 59 || Number(second) > 60 ||
    zone !== "Z" && zone !== "z" && (Number(zone.slice(1, 3)) > 23 || Number(zone.slice(4, 6)) > 59)) return null;
  const leap = second === "60";
  const milliseconds = Date.parse(`${year}-${month}-${day}T${hour}:${minute}:${leap ? "59" : second}${zone.toUpperCase()}`);
  // Match the server's timestamp() > 0 rule (fractional positive values in the first second are rejected).
  if (!Number.isFinite(milliseconds) || milliseconds < 1000) return null;
  // Chrono retains a leap second as second 59 with nanoseconds >= 1e9. Compare the pair lexicographically:
  // adding one second to a scalar instant would collapse this distinct value into the following second.
  return { seconds: BigInt(milliseconds) / 1000n, nanoseconds: BigInt(fraction.slice(0, 9).padEnd(9, "0")) + (leap ? 1000000000n : 0n) };
}
function time(value: unknown): value is string { return instant(value) !== null; }
function ordered(start: string, end: string): boolean {
  const a = instant(start)!; const b = instant(end)!;
  return b.seconds > a.seconds || b.seconds === a.seconds && b.nanoseconds >= a.nanoseconds;
}
const checkpointFields = ["status", "received_at", "lease_expires_at", "freshness", "in_current_grant", "coverage", "reference_count", "has_more", "publication_provenance", "reception_provenance"] as const;
function checkpoint(value: unknown): HumanOwnedBrokerCheckpoint {
  closed(value, checkpointFields);
  requireContract(["received", "absent", "unknown"].includes(String(value.status)));
  if (value.status !== "received") {
    requireContract(checkpointFields.slice(1).every((key) => value[key] === null));
    return { status: value.status as "absent" | "unknown", received_at: null, lease_expires_at: null, freshness: null,
      in_current_grant: null, coverage: null, reference_count: null, has_more: null, publication_provenance: null, reception_provenance: null };
  }
  requireContract(time(value.received_at) && time(value.lease_expires_at) && ordered(value.received_at, value.lease_expires_at) &&
    ["current", "stale", "historical", "clock_uncertain"].includes(String(value.freshness)) && typeof value.in_current_grant === "boolean" &&
    value.coverage === "declared_partial" && typeof value.reference_count === "number" && Number.isInteger(value.reference_count) &&
    value.reference_count >= 0 && value.reference_count <= 100 && typeof value.has_more === "boolean" &&
    value.publication_provenance === "declared" && value.reception_provenance === "observed");
  return { status: "received", received_at: value.received_at, lease_expires_at: value.lease_expires_at,
    freshness: value.freshness as "current" | "stale" | "historical" | "clock_uncertain", in_current_grant: value.in_current_grant,
    coverage: "declared_partial", reference_count: value.reference_count, has_more: value.has_more,
    publication_provenance: "declared", reception_provenance: "observed" };
}
export function parseHumanOwnedBrokerPage(value: unknown): HumanBrokerPage {
  closed(value, ["profile", "version", "context_id", "authorization_version", "source", "consistency", "evaluated_at", "runtime_inventory", "count_scope", "items", "has_more", "next_cursor", "read_receipt"]);
  requireContract(value.profile === OWNED_BROKER_PROFILE && value.version === 1 && opaque(value.context_id) &&
    authorizationVersion(value.authorization_version) && value.source === "tenant_broker_registry" && value.consistency === "live_keyset" &&
    time(value.evaluated_at) && value.runtime_inventory === "unknown" && value.count_scope === "page" &&
    Array.isArray(value.items) && value.items.length <= 100 && typeof value.has_more === "boolean" &&
    (value.next_cursor === null || typeof value.next_cursor === "string" && cursorPattern.test(value.next_cursor)) &&
    value.has_more === (value.next_cursor !== null));
  closed(value.read_receipt, ["request_id", "audit_event_id", "received_at"]);
  requireContract(brokerUuid(value.read_receipt.request_id) && brokerUuid(value.read_receipt.audit_event_id) && time(value.read_receipt.received_at));
  // The wire limit applies before normalization, including every nested summary and receipt.
  requireContract(new TextEncoder().encode(JSON.stringify(value)).byteLength <= OWNED_BROKER_PAGE_BYTES);
  const items = value.items.map((item): HumanBroker => {
    closed(item, ["broker_id", "incarnation_id", "state", "clock_uncertain", "grant", "heartbeat", "checkpoint"]);
    closed(item.grant, ["revision", "revoked", "granted_at", "not_after", "revoked_at", "lease_seconds", "authorities"]);
    closed(item.heartbeat, ["revision", "last", "current_incarnation"]);
    const grant = item.grant; const heartbeat = item.heartbeat; const checked = checkpoint(item.checkpoint);
    requireContract(brokerUuid(item.broker_id) && brokerUuid(item.incarnation_id) &&
      ["unseen", "current", "stale", "expired", "revoked", "clock_uncertain"].includes(String(item.state)) &&
      brokerRevision(grant.revision, true) && typeof grant.revoked === "boolean" && grant.revoked === (grant.revoked_at !== null) &&
      time(grant.granted_at) && time(grant.not_after) && (grant.revoked_at === null || time(grant.revoked_at)) &&
      typeof grant.lease_seconds === "number" && Number.isInteger(grant.lease_seconds) && grant.lease_seconds >= 1 && grant.lease_seconds <= 300 &&
      Array.isArray(grant.authorities) && grant.authorities.length >= 1 && grant.authorities.length <= 16 &&
      brokerRevision(heartbeat.revision) && typeof heartbeat.current_incarnation === "boolean" && typeof item.clock_uncertain === "boolean" &&
      item.clock_uncertain === (item.state === "clock_uncertain" || checked.freshness === "clock_uncertain"));
    const authorities = grant.authorities.map((authority): HumanBroker["authorities"][number] => {
      closed(authority, ["authority_id", "runtime_kind", "authority_id_redacted"]);
      requireContract(typeof authority.authority_id_redacted === "boolean" && ["docker", "podman", "kubernetes"].includes(String(authority.runtime_kind)) &&
        (authority.authority_id_redacted === true ? authority.authority_id === null : authority.authority_id_redacted === false && brokerAuthorityId(authority.authority_id)));
      return { authority_id: authority.authority_id as string | null,
        runtime_kind: authority.runtime_kind as HumanBroker["authorities"][number]["runtime_kind"],
        authority_id_redacted: authority.authority_id_redacted };
    });
    let last: HumanBroker["last_heartbeat"] = null;
    if (heartbeat.last === null) {
      requireContract(heartbeat.revision === "0" && heartbeat.current_incarnation === false);
    } else {
      closed(heartbeat.last, ["incarnation_id", "sequence", "received_at", "lease_expires_at", "heartbeat_provenance", "reception_provenance"]);
      const h = heartbeat.last;
      requireContract(brokerUuid(h.incarnation_id) && brokerRevision(h.sequence, true) && time(h.received_at) && time(h.lease_expires_at) &&
        ordered(h.received_at, h.lease_expires_at) && h.heartbeat_provenance === "declared" && h.reception_provenance === "observed" &&
        heartbeat.revision !== "0" && heartbeat.current_incarnation === (h.incarnation_id === item.incarnation_id));
      last = { incarnation_id: h.incarnation_id, sequence: h.sequence, received_at: h.received_at, lease_expires_at: h.lease_expires_at,
        heartbeat_provenance: "declared", reception_provenance: "observed" };
    }
    return {
      broker_id: item.broker_id, incarnation_id: item.incarnation_id, grant_revision: grant.revision, heartbeat_revision: heartbeat.revision,
      state: item.state as HumanBroker["state"], authorities, granted_at: grant.granted_at, not_after: grant.not_after,
      revoked_at: grant.revoked_at as string | null, last_heartbeat: last,
      owned: { clock_uncertain: item.clock_uncertain, lease_seconds: grant.lease_seconds, checkpoint: checked },
    };
  });
  requireContract(new Set(items.map((item) => item.broker_id)).size === items.length);
  return {
    version: 1, context_id: value.context_id, authorization_version: value.authorization_version,
    source: "tenant_broker_registry", consistency: "live_keyset", evaluated_at: value.evaluated_at, runtime_inventory: "unknown",
    profile: OWNED_BROKER_PROFILE, count_scope: "page", items, has_more: value.has_more, next_cursor: value.next_cursor as string | null,
    read_receipt: { request_id: value.read_receipt.request_id, audit_event_id: value.read_receipt.audit_event_id, received_at: value.read_receipt.received_at },
  };
}
export function humanOwnedBrokersUrl(cursor: string | null = null, limit?: number): string {
  const query = new URLSearchParams({ limit: pageLimit(limit) });
  if (cursor !== null) { requireContract(cursorPattern.test(cursor)); query.set("cursor", cursor); }
  return `/api/v1/human/owned/brokers?${query}`;
}
/** A valid server RFC3339 leap second remains visible verbatim when the browser cannot format it. */
export function formatBrokerDate(value: string, detailed = true): string {
  return Number.isFinite(Date.parse(value)) ? formatDate(value, detailed) : `${value} · date serveur conservée, conversion locale inconnue`;
}

const freshnessLabel = { current: "Checkpoint courant", stale: "Checkpoint périmé", historical: "Checkpoint historique", clock_uncertain: "Horloge incertaine du checkpoint" } as const;
/** Heartbeat and checkpoint are independent declarations. */
export function checkpointLabel(item: HumanBroker): string {
  const value = item.owned?.checkpoint;
  return !value ? "Checkpoint non fourni par ce profil" : value.status === "received" ? freshnessLabel[value.freshness] :
    value.status === "unknown" ? "Checkpoint inconnu" : "Aucune publication de checkpoint";
}
export function checkpointFacts(item: HumanBroker): [string, string][] {
  const value = item.owned?.checkpoint;
  if (!value) return [];
  if (value.status !== "received") return [["Checkpoint", checkpointLabel(item)], ["Portée", value.status === "unknown" ?
    "Recherche bornée : publication inconnue. L’activité reste inconnue." : "Aucune publication dans l’historique complet du broker. L’activité reste inconnue."]];
  return [["Checkpoint", checkpointLabel(item)], ["Réception du checkpoint", value.received_at], ["Expiration du checkpoint", value.lease_expires_at],
    ["Autorisation du checkpoint", value.in_current_grant ? "Dans l’autorisation courante" : "Hors de l’autorisation courante"],
    ["Couverture du checkpoint", "Publication déclarée · réception observée · couverture partielle"],
    ["Références du checkpoint", `${value.reference_count} référence(s) déclarée(s) dans cette publication${value.has_more ? " · d’autres références existent" : ""} ; ce compte ne mesure pas l’activité ni les workers du tenant.`]];
}

/** Fraction of the received heartbeat lease remaining at the control's evaluation. */
export function brokerLeaseRemaining(item: HumanBroker, evaluatedAt: string) {
  const heartbeat = item.last_heartbeat;
  if (item.state !== "current" || !item.owned || item.owned.clock_uncertain || !heartbeat ||
    heartbeat.incarnation_id !== item.incarnation_id) return null;
  const toNanoseconds = (value: string) => {
    const time = instant(value);
    // A leap-second representation can't be placed on this linear duration scale.
    return time && time.nanoseconds < 1000000000n ? time.seconds * 1000000000n + time.nanoseconds : null;
  };
  const received = toNanoseconds(heartbeat.received_at);
  const expires = toNanoseconds(heartbeat.lease_expires_at);
  const evaluation = toNanoseconds(evaluatedAt);
  if (received === null || expires === null || evaluation === null || received > evaluation || evaluation >= expires) return null;
  const duration = expires - received;
  if (duration > BigInt(item.owned.lease_seconds) * 1000000000n) return null;
  const remaining = expires - evaluation;
  const seconds = remaining / 1000000000n;
  const text = remaining % 1000000000n === 0n ? `${seconds} s` : `Moins de ${seconds + 1n} s`;
  return { remaining, duration, label: `${text} à l’évaluation serveur` };
}
