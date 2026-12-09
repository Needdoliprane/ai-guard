// Strict fail-closed wire models for GuardPort v1.1 telemetry, pending human approvals,
// and nominative egress policy management.
// Pure: no DOM, no CSS, no network, no clock.
import { HumanContractError, boundedText, object, uuid, type ReadReceipt } from "./human-model.ts";

function requireContract(condition: unknown): asserts condition {
  if (!condition) throw new HumanContractError();
}

function closed(value: unknown, required: readonly string[], optional: readonly string[] = []): asserts value is Record<string, unknown> {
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

const nonNegNum = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value) && value >= 0;

function parseReceipt(value: unknown): ReadReceipt {
  closed(value, ["request_id", "audit_event_id", "received_at"]);
  requireContract(uuid(value.request_id) && uuid(value.audit_event_id) && instant(value.received_at));
  return {
    request_id: value.request_id,
    audit_event_id: value.audit_event_id,
    received_at: value.received_at,
  };
}

// ---------------------------------------------------------------------------
// 1. GuardPort v1.1 Telemetry: GET /api/v1/human/guard/telemetry?window=...
// ---------------------------------------------------------------------------

export type GuardTelemetryWindow = "1h" | "6h" | "24h" | "7d";
export const GUARD_TELEMETRY_WINDOWS: readonly GuardTelemetryWindow[] = ["1h", "6h", "24h", "7d"];

export interface GuardVerdictCounts {
  allow: number;
  deny: number;
  require_approval: number;
}

export interface GuardTelemetryBucket {
  start_at: string;
  end_at: string;
  allow: number;
  deny: number;
  require_approval: number;
  count: number;
  p50_ms: number | null;
  p95_ms: number | null;
  egress_blocked?: number;
}

export interface GuardRevocationSummaryItem {
  revocation_id: string;
  subject_kind: string;
  subject_label: string;
  subject_key: string;
  scope: "global" | "project";
  project_label?: string | null;
  reason: string;
  actor_display_name: string;
  revoked_at: string;
  active: boolean;
}

export interface GuardEgressTelemetry {
  blocked_count: number;
  allowed_count: number;
  active_grants: number;
  recent_blocks: {
    id: string;
    destination: string;
    session_label: string;
    session_id?: string | null;
    reason: string;
    observed_at: string;
  }[];
}

export interface GuardTelemetry {
  version: 1;
  window: GuardTelemetryWindow;
  evaluated_at: string;
  verdicts: GuardVerdictCounts;
  latency_ms: { p50: number | null; p95: number | null; samples: number };
  buckets: GuardTelemetryBucket[];
  kill_switches: {
    active_count: number;
    total_count: number;
    recent: GuardRevocationSummaryItem[];
  };
  egress: GuardEgressTelemetry;
  read_receipt: ReadReceipt;
}

export function guardTelemetryUrl(window: GuardTelemetryWindow): string {
  requireContract(GUARD_TELEMETRY_WINDOWS.includes(window));
  return `/api/v1/human/guard/telemetry?window=${window}`;
}

export function parseGuardTelemetry(value: unknown, expectedWindow: GuardTelemetryWindow): GuardTelemetry {
  closed(value, [
    "version",
    "window",
    "evaluated_at",
    "verdicts",
    "latency_ms",
    "buckets",
    "kill_switches",
    "egress",
    "read_receipt",
  ]);
  requireContract(value.version === 1 && value.window === expectedWindow && instant(value.evaluated_at));

  closed(value.verdicts, ["allow", "deny", "require_approval"]);
  requireContract(
    nonNegInt(value.verdicts.allow) &&
      nonNegInt(value.verdicts.deny) &&
      nonNegInt(value.verdicts.require_approval),
  );

  closed(value.latency_ms, ["p50", "p95", "samples"]);
  requireContract(
    (value.latency_ms.p50 === null || nonNegNum(value.latency_ms.p50)) &&
      (value.latency_ms.p95 === null || nonNegNum(value.latency_ms.p95)) &&
      nonNegInt(value.latency_ms.samples),
  );

  requireContract(Array.isArray(value.buckets) && value.buckets.length <= 168);
  const buckets = value.buckets.map((b): GuardTelemetryBucket => {
    closed(b, ["start_at", "end_at", "allow", "deny", "require_approval", "count", "p50_ms", "p95_ms"], ["egress_blocked"]);
    requireContract(
      instant(b.start_at) &&
        instant(b.end_at) &&
        nonNegInt(b.allow) &&
        nonNegInt(b.deny) &&
        nonNegInt(b.require_approval) &&
        nonNegInt(b.count) &&
        (b.p50_ms === null || nonNegNum(b.p50_ms)) &&
        (b.p95_ms === null || nonNegNum(b.p95_ms)) &&
        (b.egress_blocked === undefined || nonNegInt(b.egress_blocked)),
    );
    return {
      start_at: b.start_at as string,
      end_at: b.end_at as string,
      allow: b.allow as number,
      deny: b.deny as number,
      require_approval: b.require_approval as number,
      count: b.count as number,
      p50_ms: b.p50_ms as number | null,
      p95_ms: b.p95_ms as number | null,
      ...(b.egress_blocked !== undefined ? { egress_blocked: b.egress_blocked as number } : {}),
    };
  });

  closed(value.kill_switches, ["active_count", "total_count", "recent"]);
  requireContract(
    nonNegInt(value.kill_switches.active_count) &&
      nonNegInt(value.kill_switches.total_count) &&
      Array.isArray(value.kill_switches.recent) &&
      value.kill_switches.recent.length <= 50,
  );
  const recentRevocations = value.kill_switches.recent.map((r): GuardRevocationSummaryItem => {
    closed(
      r,
      ["revocation_id", "subject_kind", "subject_label", "subject_key", "scope", "reason", "actor_display_name", "revoked_at", "active"],
      ["project_label"],
    );
    requireContract(
      boundedText(r.revocation_id, 128) &&
        boundedText(r.subject_kind, 64) &&
        boundedText(r.subject_label, 256) &&
        boundedText(r.subject_key, 256) &&
        (r.scope === "global" || r.scope === "project") &&
        boundedText(r.reason, 512) &&
        boundedText(r.actor_display_name, 160) &&
        instant(r.revoked_at) &&
        typeof r.active === "boolean",
    );
    return {
      revocation_id: r.revocation_id as string,
      subject_kind: r.subject_kind as string,
      subject_label: r.subject_label as string,
      subject_key: r.subject_key as string,
      scope: r.scope as "global" | "project",
      project_label: (r.project_label as string | null | undefined) ?? null,
      reason: r.reason as string,
      actor_display_name: r.actor_display_name as string,
      revoked_at: r.revoked_at as string,
      active: r.active as boolean,
    };
  });

  closed(value.egress, ["blocked_count", "allowed_count", "active_grants", "recent_blocks"]);
  requireContract(
    nonNegInt(value.egress.blocked_count) &&
      nonNegInt(value.egress.allowed_count) &&
      nonNegInt(value.egress.active_grants) &&
      Array.isArray(value.egress.recent_blocks) &&
      value.egress.recent_blocks.length <= 50,
  );
  const recentBlocks = value.egress.recent_blocks.map((item) => {
    closed(item, ["id", "destination", "session_label", "reason", "observed_at"], ["session_id"]);
    requireContract(
      boundedText(item.id, 128) &&
        boundedText(item.destination, 256) &&
        boundedText(item.session_label, 256) &&
        boundedText(item.reason, 512) &&
        instant(item.observed_at),
    );
    return {
      id: item.id as string,
      destination: item.destination as string,
      session_label: item.session_label as string,
      session_id: (item.session_id as string | null | undefined) ?? null,
      reason: item.reason as string,
      observed_at: item.observed_at as string,
    };
  });

  return {
    version: 1,
    window: expectedWindow,
    evaluated_at: value.evaluated_at as string,
    verdicts: {
      allow: value.verdicts.allow as number,
      deny: value.verdicts.deny as number,
      require_approval: value.verdicts.require_approval as number,
    },
    latency_ms: {
      p50: value.latency_ms.p50 as number | null,
      p95: value.latency_ms.p95 as number | null,
      samples: value.latency_ms.samples as number,
    },
    buckets,
    kill_switches: {
      active_count: value.kill_switches.active_count as number,
      total_count: value.kill_switches.total_count as number,
      recent: recentRevocations,
    },
    egress: {
      blocked_count: value.egress.blocked_count as number,
      allowed_count: value.egress.allowed_count as number,
      active_grants: value.egress.active_grants as number,
      recent_blocks: recentBlocks,
    },
    read_receipt: parseReceipt(value.read_receipt),
  };
}

// ---------------------------------------------------------------------------
// 2. Pending Human Approvals: GET /api/v1/human/approvals & POST .../decide
// ---------------------------------------------------------------------------

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired";
export type ApprovalDecisionAction = "approve" | "deny";

export interface PendingApprovalItem {
  approval_id: string;
  evaluation_id: string;
  action_label: string;
  action_summary: string;
  requester_display_name: string;
  target_scope_label: string;
  reason_code: string;
  reason_message: string;
  policy_version: string;
  status: ApprovalStatus;
  requested_at: string;
  expires_at: string | null;
  intent_digest: string;
  audit_hash: string;
  can_decide: boolean;
}

export interface PendingApprovalPage {
  version: 1;
  evaluated_at: string;
  items: PendingApprovalItem[];
  read_receipt: ReadReceipt;
}

export interface ApprovalDecisionReceipt {
  version: 1;
  approval_id: string;
  decision: ApprovalDecisionAction;
  decided_at: string;
  audit_event_id: string;
  audit_hash: string;
}

export const approvalUrls = {
  list: () => "/api/v1/human/approvals",
  decide: (approvalId: string) => {
    requireContract(boundedText(approvalId, 128) && /^[A-Za-z0-9._-]+$/.test(approvalId));
    return `/api/v1/human/approvals/${approvalId}/decide`;
  },
};

export function parsePendingApprovals(value: unknown): PendingApprovalPage {
  closed(value, ["version", "evaluated_at", "items", "read_receipt"]);
  requireContract(value.version === 1 && instant(value.evaluated_at) && Array.isArray(value.items) && value.items.length <= 200);
  const items = value.items.map((item): PendingApprovalItem => {
    closed(item, [
      "approval_id",
      "evaluation_id",
      "action_label",
      "action_summary",
      "requester_display_name",
      "target_scope_label",
      "reason_code",
      "reason_message",
      "policy_version",
      "status",
      "requested_at",
      "expires_at",
      "intent_digest",
      "audit_hash",
      "can_decide",
    ]);
    requireContract(
      boundedText(item.approval_id, 128) &&
        boundedText(item.evaluation_id, 128) &&
        boundedText(item.action_label, 256) &&
        boundedText(item.action_summary, 1024) &&
        boundedText(item.requester_display_name, 160) &&
        boundedText(item.target_scope_label, 256) &&
        boundedText(item.reason_code, 128) &&
        boundedText(item.reason_message, 1024) &&
        boundedText(item.policy_version, 128) &&
        ["pending", "approved", "denied", "expired"].includes(String(item.status)) &&
        instant(item.requested_at) &&
        (item.expires_at === null || instant(item.expires_at)) &&
        boundedText(item.intent_digest, 128) &&
        boundedText(item.audit_hash, 128) &&
        typeof item.can_decide === "boolean",
    );
    return {
      approval_id: item.approval_id as string,
      evaluation_id: item.evaluation_id as string,
      action_label: item.action_label as string,
      action_summary: item.action_summary as string,
      requester_display_name: item.requester_display_name as string,
      target_scope_label: item.target_scope_label as string,
      reason_code: item.reason_code as string,
      reason_message: item.reason_message as string,
      policy_version: item.policy_version as string,
      status: item.status as ApprovalStatus,
      requested_at: item.requested_at as string,
      expires_at: item.expires_at as string | null,
      intent_digest: item.intent_digest as string,
      audit_hash: item.audit_hash as string,
      can_decide: item.can_decide as boolean,
    };
  });
  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    items,
    read_receipt: parseReceipt(value.read_receipt),
  };
}

export function approvalDecisionBody(request: { operation_id: string; decision: ApprovalDecisionAction; reason?: string }): string {
  requireContract(
    uuid(request.operation_id) &&
      request.operation_id !== "00000000-0000-0000-0000-000000000000" &&
      (request.decision === "approve" || request.decision === "deny"),
  );
  const reason = request.reason?.trim() ?? "";
  requireContract(reason.length <= 512);
  return JSON.stringify({
    version: 1,
    operation_id: request.operation_id,
    decision: request.decision,
    ...(reason ? { reason } : {}),
  });
}

export function parseApprovalDecisionReceipt(value: unknown, approvalId: string): ApprovalDecisionReceipt {
  closed(value, ["version", "approval_id", "decision", "decided_at", "audit_event_id", "audit_hash"]);
  requireContract(
    value.version === 1 &&
      value.approval_id === approvalId &&
      (value.decision === "approve" || value.decision === "deny") &&
      instant(value.decided_at) &&
      uuid(value.audit_event_id) &&
      boundedText(value.audit_hash, 128),
  );
  return {
    version: 1,
    approval_id: value.approval_id as string,
    decision: value.decision as ApprovalDecisionAction,
    decided_at: value.decided_at as string,
    audit_event_id: value.audit_event_id as string,
    audit_hash: value.audit_hash as string,
  };
}

// ---------------------------------------------------------------------------
// 3. Egress Rules Management: GET /api/v1/human/egress/policies & mutations
// ---------------------------------------------------------------------------

export interface EgressRuleDestination {
  host: string;
  port: number;
  protocol: "https" | "http" | "tcp";
}

export interface EgressPolicyItem {
  policy_id: string;
  session_id: string;
  session_label: string;
  owner_display_name: string;
  revision: string;
  status: "active" | "revoked" | "expired";
  default_action: "deny";
  destinations: EgressRuleDestination[];
  updated_at: string;
  expires_at: string | null;
  can_manage: boolean;
}

export interface EgressPolicyPage {
  version: 1;
  evaluated_at: string;
  items: EgressPolicyItem[];
  read_receipt: ReadReceipt;
}

export const egressUrls = {
  list: () => "/api/v1/human/egress/policies",
  replace: () => "/api/v1/egress/policies/replace",
  revoke: () => "/api/v1/egress/policies/revoke",
  inspect: () => "/api/v1/egress/policies/inspect",
};

export function parseEgressPolicies(value: unknown): EgressPolicyPage {
  closed(value, ["version", "evaluated_at", "items", "read_receipt"]);
  requireContract(value.version === 1 && instant(value.evaluated_at) && Array.isArray(value.items) && value.items.length <= 200);
  const items = value.items.map((item): EgressPolicyItem => {
    closed(item, [
      "policy_id",
      "session_id",
      "session_label",
      "owner_display_name",
      "revision",
      "status",
      "default_action",
      "destinations",
      "updated_at",
      "expires_at",
      "can_manage",
    ]);
    requireContract(
      boundedText(item.policy_id, 128) &&
        boundedText(item.session_id, 128) &&
        boundedText(item.session_label, 256) &&
        boundedText(item.owner_display_name, 160) &&
        boundedText(item.revision, 32) &&
        ["active", "revoked", "expired"].includes(String(item.status)) &&
        item.default_action === "deny" &&
        Array.isArray(item.destinations) &&
        item.destinations.length <= 128 &&
        instant(item.updated_at) &&
        (item.expires_at === null || instant(item.expires_at)) &&
        typeof item.can_manage === "boolean",
    );
    const destinations = item.destinations.map((dest): EgressRuleDestination => {
      closed(dest, ["host", "port", "protocol"]);
      requireContract(
        boundedText(dest.host, 253) &&
          typeof dest.port === "number" &&
          Number.isSafeInteger(dest.port) &&
          dest.port >= 1 &&
          dest.port <= 65535 &&
          ["https", "http", "tcp"].includes(String(dest.protocol)),
      );
      return {
        host: dest.host as string,
        port: dest.port as number,
        protocol: dest.protocol as "https" | "http" | "tcp",
      };
    });
    return {
      policy_id: item.policy_id as string,
      session_id: item.session_id as string,
      session_label: item.session_label as string,
      owner_display_name: item.owner_display_name as string,
      revision: item.revision as string,
      status: item.status as "active" | "revoked" | "expired",
      default_action: "deny",
      destinations,
      updated_at: item.updated_at as string,
      expires_at: item.expires_at as string | null,
      can_manage: item.can_manage as boolean,
    };
  });
  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    items,
    read_receipt: parseReceipt(value.read_receipt),
  };
}
