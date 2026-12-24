// Pure fail-closed wire models for the 5 newly wired human egress endpoints:
// - GET  /api/v1/human/egress/attempts
// - GET  /api/v1/human/egress/grants
// - GET  /api/v1/human/egress/coverage
// - GET  /api/v1/human/egress/summary
// - POST /api/v1/human/egress/simulate
// Zero DOM, zero CSS, zero network, zero clock.
import { HumanContractError, boundedText, object, uuid, type ReadReceipt } from "./human-model.ts";
import type { EgressRuleDestination } from "./guard-telemetry-model.ts";

function requireContract(condition: unknown): asserts condition {
  if (!condition) throw new HumanContractError();
}

function closed(
  value: unknown,
  required: readonly string[],
  optional: readonly string[] = [],
): asserts value is Record<string, unknown> {
  requireContract(object(value));
  const keys = Object.keys(value);
  const allowed = new Set([...required, ...optional]);
  requireContract(required.every((k) => Object.hasOwn(value, k)) && keys.every((k) => allowed.has(k)));
}

const instant = (value: unknown): value is string =>
  typeof value === "string" &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(value) &&
  Number.isFinite(Date.parse(value));

const nonNegInt = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

const decimalSeq = (value: unknown): value is string =>
  typeof value === "string" && /^(?:0|[1-9][0-9]{0,18})$/.test(value);

const nullableBounded = (value: unknown, max: number): value is string | null =>
  value === null || boundedText(value, max);

const nullableInstant = (value: unknown): value is string | null => value === null || instant(value);

const nullableNonNegInt = (value: unknown): value is number | null => value === null || nonNegInt(value);

function parseReceipt(value: unknown): ReadReceipt {
  closed(value, ["request_id", "audit_event_id", "received_at"]);
  requireContract(uuid(value.request_id) && uuid(value.audit_event_id) && instant(value.received_at));
  return {
    request_id: value.request_id,
    audit_event_id: value.audit_event_id,
    received_at: value.received_at,
  };
}

function parseDestination(value: unknown): EgressRuleDestination {
  closed(value, ["host", "port", "protocol"]);
  requireContract(
    boundedText(value.host, 253) &&
      nonNegInt(value.port) &&
      value.port >= 1 &&
      value.port <= 65535 &&
      (value.protocol === "https" || value.protocol === "http" || value.protocol === "tcp"),
  );
  return {
    host: value.host as string,
    port: value.port as number,
    protocol: value.protocol as "https" | "http" | "tcp",
  };
}

// ---------------------------------------------------------------------------
// 1. Egress Attempts: GET /api/v1/human/egress/attempts
// ---------------------------------------------------------------------------

export type EgressAttemptOutcome = "allow" | "deny" | "review" | "direct_drop";
export type EgressConnectionStatus = "not_observed" | "connected" | "failed" | "closed";

export interface EgressAttemptsQueryV1 {
  limit?: number;
  cursor?: string | null;
  outcome?: EgressAttemptOutcome;
  session_id?: string;
  host?: string;
}

export interface EgressAttemptItemV1 {
  attempt_id: string;
  kind: "decision" | "direct_drop";
  decision_id: string | null;
  grant_id: string | null;
  session_id: string | null;
  session_label: string;
  worker_id: string | null;
  destination: string;
  host: string;
  port: number | null;
  protocol: "https" | "http" | "tcp";
  outcome: EgressAttemptOutcome;
  reason: string;
  policy_source: string | null;
  connection_status: EgressConnectionStatus;
  connection_failure: string | null;
  bytes_up: number | null;
  bytes_down: number | null;
  duration_ms: number | null;
  ipv4_no_route: number | null;
  ipv6_no_route: number | null;
  observed_at: string;
  audit_seq: string;
  can_approve: boolean;
}

export interface EgressAttemptsPageV1 {
  version: 1;
  evaluated_at: string;
  items: EgressAttemptItemV1[];
  has_more: boolean;
  next_cursor: string | null;
  read_receipt: ReadReceipt;
}

// ---------------------------------------------------------------------------
// 2. Egress Grants: GET /api/v1/human/egress/grants
// ---------------------------------------------------------------------------

export type EgressGrantStatus = "active" | "revoke_requested" | "revoked" | "expired" | "pending";

export interface EgressGrantsQueryV1 {
  limit?: number;
  status?: EgressGrantStatus;
}

export interface EgressGrantItemV1 {
  grant_id: string;
  source_kind: "policy_scope" | "temporary_grant";
  selector_kind: "tenant" | "session";
  session_id: string | null;
  session_label: string;
  revision: string | null;
  epoch: string | null;
  status: EgressGrantStatus;
  destinations: EgressRuleDestination[];
  approver_display_name: string;
  reason: string | null;
  issued_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  can_revoke: boolean;
}

export interface EgressGrantsPageV1 {
  version: 1;
  evaluated_at: string;
  items: EgressGrantItemV1[];
  read_receipt: ReadReceipt;
}

// ---------------------------------------------------------------------------
// 3. Egress Coverage: GET /api/v1/human/egress/coverage
// ---------------------------------------------------------------------------

export interface EgressCoverageV1 {
  version: 1;
  evaluated_at: string;
  default_policy: "deny_all";
  enforcement_mode: "broker_proxy_v1" | "web_egress_mediator" | "deny_all_only";
  broker_proxy: {
    status: "active" | "configured" | "inactive";
    open_channels: number;
    last_channel_at: string | null;
  };
  web_egress_mediator: {
    status: "configured" | "not_configured";
    revocation_latency_max_seconds: number;
    enforces_pinned_ip_dial: boolean;
    enforces_ssrf_block: boolean;
  };
  direct_attempt_sensor: {
    status: "observed" | "direct_attempts_unobserved";
    backend: "linux_netfilter" | "k8s_cilium_hubble" | "unsupported_macos";
    host_platform: "linux" | "macos";
    observed_drops_total: number;
    last_observation_at: string | null;
    honesty_note: string;
  };
  tls_inspection: {
    mode: "opaque_connect_tunnel";
    inspects_payload: false;
    note: string;
  };
  remote_tools: {
    web_tools_mediated: boolean;
    mcp_remote_mediated: boolean;
    uncovered_paths: string[];
  };
  read_receipt: ReadReceipt;
}

// ---------------------------------------------------------------------------
// 4. Egress Summary: GET /api/v1/human/egress/summary
// ---------------------------------------------------------------------------

export interface EgressSummaryV1 {
  version: 1;
  evaluated_at: string;
  active_policies: number;
  active_grants: number;
  pending_reviews: number;
  allowed_attempts: number;
  denied_attempts: number;
  direct_drops: number;
  revoking_policies: number;
  active_kill_switches: number;
  default_deny_active: boolean;
  read_receipt: ReadReceipt;
}

// ---------------------------------------------------------------------------
// 5. Egress Live Simulator: POST /api/v1/human/egress/simulate
// ---------------------------------------------------------------------------

export interface EgressSimulateRequestV1 {
  host: string;
  port: number;
  protocol?: "https" | "http" | "tcp";
  session_id?: string | null;
}

export interface EgressSimulateResultV1 {
  version: 1;
  evaluated_at: string;
  host: string;
  port: number;
  protocol: "https" | "http" | "tcp";
  session_id: string | null;
  verdict: "allow" | "deny" | "review";
  reason_code: string;
  matched_policy_id: string | null;
  matched_grant_id: string | null;
  ssrf_blocked: boolean;
  mutated: false;
  read_receipt: ReadReceipt;
}

// ---------------------------------------------------------------------------
// URL Builders & Body Serializers
// ---------------------------------------------------------------------------

const ALLOWED_OUTCOMES = new Set<string>(["allow", "deny", "review", "direct_drop"]);
const ALLOWED_GRANT_STATUSES = new Set<string>(["active", "pending", "expired", "revoked", "revoke_requested"]);
const ALLOWED_PROTOCOLS = new Set<string>(["https", "http", "tcp"]);

export const humanEgressUrls = {
  attempts: (query: EgressAttemptsQueryV1 = {}): string => {
    const params = new URLSearchParams();
    if (query.limit !== undefined) {
      requireContract(Number.isInteger(query.limit) && query.limit >= 1 && query.limit <= 100);
      params.set("limit", String(query.limit));
    }
    if (query.cursor !== undefined && query.cursor !== null) {
      requireContract(decimalSeq(query.cursor) && query.cursor !== "0");
      params.set("cursor", query.cursor);
    }
    if (query.outcome !== undefined) {
      requireContract(ALLOWED_OUTCOMES.has(query.outcome));
      params.set("outcome", query.outcome);
    }
    if (query.session_id !== undefined && query.session_id.trim().length > 0) {
      const sid = query.session_id.trim();
      requireContract(boundedText(sid, 128));
      params.set("session_id", sid);
    }
    if (query.host !== undefined && query.host.trim().length > 0) {
      const h = query.host.trim();
      requireContract(boundedText(h, 128));
      params.set("host", h);
    }
    const qs = params.toString();
    return qs ? `/api/v1/human/egress/attempts?${qs}` : "/api/v1/human/egress/attempts";
  },
  grants: (query: EgressGrantsQueryV1 = {}): string => {
    const params = new URLSearchParams();
    if (query.limit !== undefined) {
      requireContract(Number.isInteger(query.limit) && query.limit >= 1 && query.limit <= 100);
      params.set("limit", String(query.limit));
    }
    if (query.status !== undefined) {
      requireContract(ALLOWED_GRANT_STATUSES.has(query.status));
      params.set("status", query.status);
    }
    const qs = params.toString();
    return qs ? `/api/v1/human/egress/grants?${qs}` : "/api/v1/human/egress/grants";
  },
  coverage: (): string => "/api/v1/human/egress/coverage",
  summary: (): string => "/api/v1/human/egress/summary",
  simulate: (): string => "/api/v1/human/egress/simulate",
};

export function egressSimulateBody(req: EgressSimulateRequestV1): string {
  const host = req.host.trim();
  requireContract(
    boundedText(host, 253) &&
      Number.isInteger(req.port) &&
      req.port >= 1 &&
      req.port <= 65535 &&
      (req.protocol === undefined || ALLOWED_PROTOCOLS.has(req.protocol)),
  );
  let sessionId: string | null = null;
  if (req.session_id !== undefined && req.session_id !== null && req.session_id.trim().length > 0) {
    const sid = req.session_id.trim();
    requireContract(boundedText(sid, 128));
    sessionId = sid;
  }
  return JSON.stringify({
    version: 1,
    host,
    port: req.port,
    ...(req.protocol !== undefined ? { protocol: req.protocol } : {}),
    session_id: sessionId,
  });
}

// ---------------------------------------------------------------------------
// Strict Fail-Closed Response Parsers
// ---------------------------------------------------------------------------

export function parseEgressAttempts(value: unknown): EgressAttemptsPageV1 {
  closed(value, ["version", "evaluated_at", "items", "has_more", "next_cursor", "read_receipt"]);
  requireContract(
    value.version === 1 &&
      instant(value.evaluated_at) &&
      Array.isArray(value.items) &&
      value.items.length <= 100 &&
      typeof value.has_more === "boolean" &&
      (value.next_cursor === null || decimalSeq(value.next_cursor)) &&
      value.has_more === (value.next_cursor !== null),
  );
  const items = value.items.map((item): EgressAttemptItemV1 => {
    closed(item, [
      "attempt_id",
      "kind",
      "decision_id",
      "grant_id",
      "session_id",
      "session_label",
      "worker_id",
      "destination",
      "host",
      "port",
      "protocol",
      "outcome",
      "reason",
      "policy_source",
      "connection_status",
      "connection_failure",
      "bytes_up",
      "bytes_down",
      "duration_ms",
      "ipv4_no_route",
      "ipv6_no_route",
      "observed_at",
      "audit_seq",
      "can_approve",
    ]);
    requireContract(
      boundedText(item.attempt_id, 128) &&
        (item.kind === "decision" || item.kind === "direct_drop") &&
        nullableBounded(item.decision_id, 128) &&
        nullableBounded(item.grant_id, 128) &&
        nullableBounded(item.session_id, 128) &&
        boundedText(item.session_label, 160) &&
        nullableBounded(item.worker_id, 128) &&
        boundedText(item.destination, 256) &&
        boundedText(item.host, 253) &&
        (item.port === null || (nonNegInt(item.port) && item.port >= 1 && item.port <= 65535)) &&
        ALLOWED_PROTOCOLS.has(String(item.protocol)) &&
        ALLOWED_OUTCOMES.has(String(item.outcome)) &&
        boundedText(item.reason, 128) &&
        nullableBounded(item.policy_source, 64) &&
        ["not_observed", "connected", "failed", "closed"].includes(String(item.connection_status)) &&
        nullableBounded(item.connection_failure, 128) &&
        nullableNonNegInt(item.bytes_up) &&
        nullableNonNegInt(item.bytes_down) &&
        nullableNonNegInt(item.duration_ms) &&
        nullableNonNegInt(item.ipv4_no_route) &&
        nullableNonNegInt(item.ipv6_no_route) &&
        instant(item.observed_at) &&
        decimalSeq(item.audit_seq) &&
        typeof item.can_approve === "boolean",
    );
    return {
      attempt_id: item.attempt_id as string,
      kind: item.kind as "decision" | "direct_drop",
      decision_id: item.decision_id as string | null,
      grant_id: item.grant_id as string | null,
      session_id: item.session_id as string | null,
      session_label: item.session_label as string,
      worker_id: item.worker_id as string | null,
      destination: item.destination as string,
      host: item.host as string,
      port: item.port as number | null,
      protocol: item.protocol as "https" | "http" | "tcp",
      outcome: item.outcome as EgressAttemptOutcome,
      reason: item.reason as string,
      policy_source: item.policy_source as string | null,
      connection_status: item.connection_status as EgressConnectionStatus,
      connection_failure: item.connection_failure as string | null,
      bytes_up: item.bytes_up as number | null,
      bytes_down: item.bytes_down as number | null,
      duration_ms: item.duration_ms as number | null,
      ipv4_no_route: item.ipv4_no_route as number | null,
      ipv6_no_route: item.ipv6_no_route as number | null,
      observed_at: item.observed_at as string,
      audit_seq: item.audit_seq as string,
      can_approve: item.can_approve as boolean,
    };
  });
  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    items,
    has_more: value.has_more as boolean,
    next_cursor: value.next_cursor as string | null,
    read_receipt: parseReceipt(value.read_receipt),
  };
}

export function parseEgressGrants(value: unknown): EgressGrantsPageV1 {
  closed(value, ["version", "evaluated_at", "items", "read_receipt"]);
  requireContract(
    value.version === 1 &&
      instant(value.evaluated_at) &&
      Array.isArray(value.items) &&
      value.items.length <= 100,
  );
  const items = value.items.map((item): EgressGrantItemV1 => {
    closed(item, [
      "grant_id",
      "source_kind",
      "selector_kind",
      "session_id",
      "session_label",
      "revision",
      "epoch",
      "status",
      "destinations",
      "approver_display_name",
      "reason",
      "issued_at",
      "expires_at",
      "revoked_at",
      "can_revoke",
    ]);
    requireContract(
      boundedText(item.grant_id, 128) &&
        (item.source_kind === "policy_scope" || item.source_kind === "temporary_grant") &&
        (item.selector_kind === "tenant" || item.selector_kind === "session") &&
        nullableBounded(item.session_id, 128) &&
        boundedText(item.session_label, 256) &&
        nullableBounded(item.revision, 32) &&
        nullableBounded(item.epoch, 32) &&
        ALLOWED_GRANT_STATUSES.has(String(item.status)) &&
        Array.isArray(item.destinations) &&
        item.destinations.length <= 128 &&
        boundedText(item.approver_display_name, 160) &&
        nullableBounded(item.reason, 256) &&
        instant(item.issued_at) &&
        nullableInstant(item.expires_at) &&
        nullableInstant(item.revoked_at) &&
        typeof item.can_revoke === "boolean",
    );
    return {
      grant_id: item.grant_id as string,
      source_kind: item.source_kind as "policy_scope" | "temporary_grant",
      selector_kind: item.selector_kind as "tenant" | "session",
      session_id: item.session_id as string | null,
      session_label: item.session_label as string,
      revision: item.revision as string | null,
      epoch: item.epoch as string | null,
      status: item.status as EgressGrantStatus,
      destinations: item.destinations.map(parseDestination),
      approver_display_name: item.approver_display_name as string,
      reason: item.reason as string | null,
      issued_at: item.issued_at as string,
      expires_at: item.expires_at as string | null,
      revoked_at: item.revoked_at as string | null,
      can_revoke: item.can_revoke as boolean,
    };
  });
  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    items,
    read_receipt: parseReceipt(value.read_receipt),
  };
}

export function parseEgressCoverage(value: unknown): EgressCoverageV1 {
  closed(value, [
    "version",
    "evaluated_at",
    "default_policy",
    "enforcement_mode",
    "broker_proxy",
    "web_egress_mediator",
    "direct_attempt_sensor",
    "tls_inspection",
    "remote_tools",
    "read_receipt",
  ]);
  requireContract(
    value.version === 1 &&
      instant(value.evaluated_at) &&
      value.default_policy === "deny_all" &&
      ["broker_proxy_v1", "web_egress_mediator", "deny_all_only"].includes(String(value.enforcement_mode)),
  );

  closed(value.broker_proxy, ["status", "open_channels", "last_channel_at"]);
  requireContract(
    ["active", "configured", "inactive"].includes(String(value.broker_proxy.status)) &&
      nonNegInt(value.broker_proxy.open_channels) &&
      nullableInstant(value.broker_proxy.last_channel_at),
  );

  closed(value.web_egress_mediator, [
    "status",
    "revocation_latency_max_seconds",
    "enforces_pinned_ip_dial",
    "enforces_ssrf_block",
  ]);
  requireContract(
    ["configured", "not_configured"].includes(String(value.web_egress_mediator.status)) &&
      nonNegInt(value.web_egress_mediator.revocation_latency_max_seconds) &&
      typeof value.web_egress_mediator.enforces_pinned_ip_dial === "boolean" &&
      typeof value.web_egress_mediator.enforces_ssrf_block === "boolean",
  );

  closed(value.direct_attempt_sensor, [
    "status",
    "backend",
    "host_platform",
    "observed_drops_total",
    "last_observation_at",
    "honesty_note",
  ]);
  requireContract(
    ["observed", "direct_attempts_unobserved"].includes(String(value.direct_attempt_sensor.status)) &&
      ["linux_netfilter", "k8s_cilium_hubble", "unsupported_macos"].includes(
        String(value.direct_attempt_sensor.backend),
      ) &&
      ["linux", "macos"].includes(String(value.direct_attempt_sensor.host_platform)) &&
      nonNegInt(value.direct_attempt_sensor.observed_drops_total) &&
      nullableInstant(value.direct_attempt_sensor.last_observation_at) &&
      boundedText(value.direct_attempt_sensor.honesty_note, 512),
  );
  // Fail-closed honesty check: macOS must never claim observed direct-attempt counters.
  if (value.direct_attempt_sensor.host_platform === "macos") {
    requireContract(value.direct_attempt_sensor.status === "direct_attempts_unobserved");
  }

  closed(value.tls_inspection, ["mode", "inspects_payload", "note"]);
  requireContract(
    value.tls_inspection.mode === "opaque_connect_tunnel" &&
      value.tls_inspection.inspects_payload === false &&
      boundedText(value.tls_inspection.note, 512),
  );

  closed(value.remote_tools, ["web_tools_mediated", "mcp_remote_mediated", "uncovered_paths"]);
  requireContract(
    typeof value.remote_tools.web_tools_mediated === "boolean" &&
      typeof value.remote_tools.mcp_remote_mediated === "boolean" &&
      Array.isArray(value.remote_tools.uncovered_paths) &&
      value.remote_tools.uncovered_paths.length <= 32 &&
      value.remote_tools.uncovered_paths.every((p) => boundedText(p, 128)),
  );

  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    default_policy: "deny_all",
    enforcement_mode: value.enforcement_mode as EgressCoverageV1["enforcement_mode"],
    broker_proxy: {
      status: value.broker_proxy.status as EgressCoverageV1["broker_proxy"]["status"],
      open_channels: value.broker_proxy.open_channels as number,
      last_channel_at: value.broker_proxy.last_channel_at as string | null,
    },
    web_egress_mediator: {
      status: value.web_egress_mediator.status as EgressCoverageV1["web_egress_mediator"]["status"],
      revocation_latency_max_seconds: value.web_egress_mediator.revocation_latency_max_seconds as number,
      enforces_pinned_ip_dial: value.web_egress_mediator.enforces_pinned_ip_dial as boolean,
      enforces_ssrf_block: value.web_egress_mediator.enforces_ssrf_block as boolean,
    },
    direct_attempt_sensor: {
      status: value.direct_attempt_sensor.status as EgressCoverageV1["direct_attempt_sensor"]["status"],
      backend: value.direct_attempt_sensor.backend as EgressCoverageV1["direct_attempt_sensor"]["backend"],
      host_platform: value.direct_attempt_sensor.host_platform as EgressCoverageV1["direct_attempt_sensor"]["host_platform"],
      observed_drops_total: value.direct_attempt_sensor.observed_drops_total as number,
      last_observation_at: value.direct_attempt_sensor.last_observation_at as string | null,
      honesty_note: value.direct_attempt_sensor.honesty_note as string,
    },
    tls_inspection: {
      mode: "opaque_connect_tunnel",
      inspects_payload: false,
      note: value.tls_inspection.note as string,
    },
    remote_tools: {
      web_tools_mediated: value.remote_tools.web_tools_mediated as boolean,
      mcp_remote_mediated: value.remote_tools.mcp_remote_mediated as boolean,
      uncovered_paths: value.remote_tools.uncovered_paths as string[],
    },
    read_receipt: parseReceipt(value.read_receipt),
  };
}

export function parseEgressSummary(value: unknown): EgressSummaryV1 {
  closed(value, [
    "version",
    "evaluated_at",
    "active_policies",
    "active_grants",
    "pending_reviews",
    "allowed_attempts",
    "denied_attempts",
    "direct_drops",
    "revoking_policies",
    "active_kill_switches",
    "default_deny_active",
    "read_receipt",
  ]);
  requireContract(
    value.version === 1 &&
      instant(value.evaluated_at) &&
      nonNegInt(value.active_policies) &&
      nonNegInt(value.active_grants) &&
      nonNegInt(value.pending_reviews) &&
      nonNegInt(value.allowed_attempts) &&
      nonNegInt(value.denied_attempts) &&
      nonNegInt(value.direct_drops) &&
      nonNegInt(value.revoking_policies) &&
      nonNegInt(value.active_kill_switches) &&
      typeof value.default_deny_active === "boolean",
  );
  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    active_policies: value.active_policies as number,
    active_grants: value.active_grants as number,
    pending_reviews: value.pending_reviews as number,
    allowed_attempts: value.allowed_attempts as number,
    denied_attempts: value.denied_attempts as number,
    direct_drops: value.direct_drops as number,
    revoking_policies: value.revoking_policies as number,
    active_kill_switches: value.active_kill_switches as number,
    default_deny_active: value.default_deny_active as boolean,
    read_receipt: parseReceipt(value.read_receipt),
  };
}

export interface EgressKeepDeniedReceiptV1 {
  version: 1;
  attempt_id: string;
  decision: "keep_denied";
  decided_at: string;
  audit_event_id: string;
  audit_hash: string;
}

export function egressKeepDeniedUrl(attemptId: string): string {
  requireContract(boundedText(attemptId, 128) && !attemptId.includes("/") && !attemptId.includes("?"));
  return `/api/v1/human/egress/attempts/${encodeURIComponent(attemptId)}/keep-denied`;
}

export function egressKeepDeniedBody(operationId: string, reason?: string): string {
  requireContract(uuid(operationId));
  return JSON.stringify({
    version: 1,
    operation_id: operationId,
    ...(reason && reason.trim() ? { reason: reason.trim() } : {}),
  });
}

export function parseEgressKeepDeniedReceipt(value: unknown): EgressKeepDeniedReceiptV1 {
  closed(value, ["version", "attempt_id", "decision", "decided_at", "audit_event_id", "audit_hash"]);
  requireContract(
    value.version === 1 &&
      boundedText(value.attempt_id, 128) &&
      value.decision === "keep_denied" &&
      instant(value.decided_at) &&
      uuid(value.audit_event_id) &&
      boundedText(value.audit_hash, 128),
  );
  return {
    version: 1,
    attempt_id: value.attempt_id as string,
    decision: "keep_denied",
    decided_at: value.decided_at as string,
    audit_event_id: value.audit_event_id as string,
    audit_hash: value.audit_hash as string,
  };
}

export function parseEgressSimulateResult(value: unknown): EgressSimulateResultV1 {
  closed(value, [
    "version",
    "evaluated_at",
    "host",
    "port",
    "protocol",
    "session_id",
    "verdict",
    "reason_code",
    "matched_policy_id",
    "matched_grant_id",
    "ssrf_blocked",
    "mutated",
    "read_receipt",
  ]);
  // Fail-closed invariant: read-only simulation must NEVER report mutation.
  requireContract(
    value.version === 1 &&
      instant(value.evaluated_at) &&
      boundedText(value.host, 253) &&
      nonNegInt(value.port) &&
      value.port >= 1 &&
      value.port <= 65535 &&
      ALLOWED_PROTOCOLS.has(String(value.protocol)) &&
      nullableBounded(value.session_id, 128) &&
      ["allow", "deny", "review"].includes(String(value.verdict)) &&
      boundedText(value.reason_code, 128) &&
      nullableBounded(value.matched_policy_id, 128) &&
      nullableBounded(value.matched_grant_id, 128) &&
      typeof value.ssrf_blocked === "boolean" &&
      value.mutated === false,
  );
  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    host: value.host as string,
    port: value.port as number,
    protocol: value.protocol as "https" | "http" | "tcp",
    session_id: value.session_id as string | null,
    verdict: value.verdict as "allow" | "deny" | "review",
    reason_code: value.reason_code as string,
    matched_policy_id: value.matched_policy_id as string | null,
    matched_grant_id: value.matched_grant_id as string | null,
    ssrf_blocked: value.ssrf_blocked as boolean,
    mutated: false,
    read_receipt: parseReceipt(value.read_receipt),
  };
}
