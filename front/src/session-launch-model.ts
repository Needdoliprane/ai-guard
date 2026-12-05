// Strict wire models of the nominative session-launch journey served by the owned human routes:
// POST /api/v1/human/owned/sessions/prepare, POST /api/v1/human/owned/sessions/launch and
// GET /api/v1/human/owned/sessions/preparations/{operation_id}.
// Pure: no DOM, no network, no clock. The control resolves the target, the grant and the audit; the browser only
// names an opaque target and its expected revision, never a host path, argv, image, credential or provider choice.
// Accepted launch, start issued and runtime-observed running stay separate facts: a launch receipt proves the durable
// launch authority and the retained conversation binding, not a running worker.
import { HumanContractError, authorizationVersion, boundedText, object, opaque, pageLimit, uuid, type HumanContext, type ReadReceipt } from "./human-model.ts";
import { can } from "./access-model.ts";

function require(condition: unknown): asserts condition { if (!condition) throw new HumanContractError(); }
function closed(value: unknown, fields: readonly string[]): asserts value is Record<string, unknown> {
  require(object(value) && Object.keys(value).length === fields.length && fields.every((field) => Object.hasOwn(value, field)));
}
const hex64 = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
// RFC3339 instant, bounded as the control bounds it (40 bytes for the preparation deadline).
const instant = (value: unknown, max = 40): value is string =>
  typeof value === "string" && value.length > 0 && new TextEncoder().encode(value).length <= max &&
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$/.test(value) && Number.isFinite(Date.parse(value));
// The control carries revisions and audit positions as JSON numbers (u64 / i64), not decimal strings.
const revisionNumber = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 1 && value <= 9223372036854775807;
type TargetRevision = number | bigint;
const targetRevision = (value: unknown): value is TargetRevision =>
  revisionNumber(value) || typeof value === "bigint" && value > 0n && value <= 9223372036854775807n;

/** JSON.parse exposes the original number token to the reviver on supported browsers. Never reconstruct a rounded integer. */
export function exactTargetRevision(key: string, value: unknown, context?: { source?: string }) {
  if (key !== "target_revision" || typeof value !== "number" || Number.isSafeInteger(value)) return value;
  const source = context?.source;
  require(source !== undefined && /^[1-9][0-9]{0,18}$/.test(source));
  return BigInt(source);
}
const auditSeq = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const epochNumber = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
// A canonical hyphenated UUID, never nil: the control refuses a nil operation or target.
const canonicalUuid = (value: unknown): value is string => uuid(value) && value === value.toLowerCase() && value !== "00000000-0000-0000-0000-000000000000";
const nullableText = (value: unknown, max: number): value is string | null => value === null || boundedText(value, max);

/** Upper bound of one prepare or launch body, exactly as the route enforces it. */
export const SESSION_LAUNCH_BODY_BYTES = 4096;
/** The preparation deadline must lie in the future; the control revalidates it against its own clock. */
export const SESSION_PREPARE_TTL_MS = 10 * 60 * 1000;

export interface ConversationLaunchMode {
  profile: "broker_execution_owned_v2";
  protocol: "deterministic_peer_v1" | "codex_app_server_v2" | "claude_stream_json";
  client_revision: string;
}

export function parseConversationLaunchMode(value: unknown): ConversationLaunchMode {
  closed(value, ["profile", "protocol", "client_revision"]);
  require(value.profile === "broker_execution_owned_v2" &&
    (value.protocol === "deterministic_peer_v1" || value.protocol === "codex_app_server_v2" || value.protocol === "claude_stream_json") &&
    boundedText(value.client_revision, 128));
  return { profile: value.profile, protocol: value.protocol, client_revision: value.client_revision };
}

export interface SessionLaunchTarget {
  launch_target_id: string;
  revision: string;
  display_name: string | null;
  conversation?: ConversationLaunchMode;
  conversation_unavailable?: boolean;
}
export interface SessionLaunchTargetPage {
  version: 1;
  context_id: string;
  authorization_version: string;
  evaluated_at: string;
  count_scope: "page";
  items: SessionLaunchTarget[];
  next_cursor: string | null;
  has_more: boolean;
  read_receipt: ReadReceipt;
}
const targetCursor = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{1082}$/.test(value);

export function parseSessionTargets(value: unknown): SessionLaunchTargetPage {
  closed(value, ["version", "context_id", "authorization_version", "evaluated_at", "count_scope", "items", "next_cursor", "has_more", "read_receipt"]);
  require(value.version === 1 && opaque(value.context_id) && authorizationVersion(value.authorization_version) &&
    instant(value.evaluated_at) && value.count_scope === "page" && Array.isArray(value.items) && value.items.length <= 100 &&
    (value.next_cursor === null || targetCursor(value.next_cursor)) && value.has_more === (value.next_cursor !== null));
  closed(value.read_receipt, ["request_id", "audit_event_id", "received_at"]);
  require(canonicalUuid(value.read_receipt.request_id) && canonicalUuid(value.read_receipt.audit_event_id) && instant(value.read_receipt.received_at));
  const items = value.items.map((item): SessionLaunchTarget => {
    const fields = ["launch_target_id", "revision", "display_name"];
    require(object(item));
    if (Object.hasOwn(item, "conversation")) fields.push("conversation");
    if (Object.hasOwn(item, "conversation_unavailable")) fields.push("conversation_unavailable");
    closed(item, fields);
    require(canonicalUuid(item.launch_target_id) && typeof item.revision === "string" && /^[1-9][0-9]{0,18}$/.test(item.revision) &&
      BigInt(item.revision) <= 9223372036854775807n && (item.display_name === null || typeof item.display_name === "string" &&
        Array.from(item.display_name).length <= 64 && item.display_name === item.display_name.trim() &&
        /^[\p{Alphabetic}\p{Number} .'’()-]+$/u.test(item.display_name)));
    require(!Object.hasOwn(item, "conversation_unavailable") || typeof item.conversation_unavailable === "boolean" &&
      (!item.conversation_unavailable || !Object.hasOwn(item, "conversation")));
    return { launch_target_id: item.launch_target_id, revision: item.revision, display_name: item.display_name,
      ...(typeof item.conversation_unavailable === "boolean" && { conversation_unavailable: item.conversation_unavailable }),
      ...(Object.hasOwn(item, "conversation") && { conversation: parseConversationLaunchMode(item.conversation) }) };
  });
  require(new Set(items.map(item => item.launch_target_id)).size === items.length);
  return { version: 1, context_id: value.context_id, authorization_version: value.authorization_version, count_scope: "page",
    evaluated_at: value.evaluated_at, next_cursor: value.next_cursor, has_more: value.next_cursor !== null, items,
    read_receipt: { request_id: value.read_receipt.request_id, audit_event_id: value.read_receipt.audit_event_id, received_at: value.read_receipt.received_at } };
}

/** The exact retained intent of one preparation. `expected_target_revision` is the revision the caller read. */
export interface SessionPrepareRequest {
  version: 1; operation_id: string; launch_target_id: string; expected_target_revision: TargetRevision; expires_at: string;
  conversation?: ConversationLaunchMode;
}
/** The durable receipt of one retained preparation. It confers no grant, reservation or start claim by itself. */
export interface SessionPrepareReceipt {
  version: 1; operation_id: string; preparation_id: string; launch_target_id: string; target_revision: TargetRevision;
  input_hash: string; expires_at: string; audit_seq: number; audit_hash: string; replayed: boolean;
  conversation?: ConversationLaunchMode;
}
/** The exact launch commit of one retained preparation, consumed by reference and exact fingerprint. */
export interface SessionLaunchRequest {
  version: 1; operation_id: string; launch_target_id: string; expected_target_revision: TargetRevision;
  preparation_operation_id: string; preparation_input_hash: string;
}
/** The retained conversation binding created during launch. Broker-side facts stay unknown until admission. */
export interface SessionConversationBinding {
  version: 1; tenant_id: string; source_id: string; session_id: string; launch_target_id: string; target_revision: TargetRevision;
  broker_id: string | null; broker_incarnation: string | null; worker_id: string | null; attempt_id: string | null;
  runtime_instance: string | null; input_epoch: number; provider: string | null; protocol: string | null;
  expires_at: string; status: "prepared";
}
/** The durable receipt of one committed launch: authority and grant, not a running worker. */
export interface SessionLaunchReceipt {
  version: 1; operation_id: string; launch_id: string; session_id: string; launch_target_id: string; target_revision: TargetRevision;
  preparation_operation_id: string; preparation_id: string; input_hash: string; grant_revision: number; grant_audit_seq: number;
  grant_audit_hash: string; audit_seq: number; audit_hash: string; conversation: SessionConversationBinding; replayed: boolean;
}

/** The closed body of one preparation, checked against its bounds before any request. */
function bodyWithRevision(fields: object, revision: TargetRevision): string {
  // JSON has no BigInt. The caller validated this integer, so its base-10 form is an exact JSON number literal.
  return `${JSON.stringify(fields).slice(0, -1)},"expected_target_revision":${revision}}`;
}
export function sessionPrepareBody(request: SessionPrepareRequest): string {
  require(request.version === 1 && canonicalUuid(request.operation_id) && canonicalUuid(request.launch_target_id) &&
    targetRevision(request.expected_target_revision) && instant(request.expires_at, 40));
  const body = bodyWithRevision({ version: 1, operation_id: request.operation_id, launch_target_id: request.launch_target_id,
    expires_at: request.expires_at,
    ...(request.conversation !== undefined && { conversation: parseConversationLaunchMode(request.conversation) }) }, request.expected_target_revision);
  require(new TextEncoder().encode(body).length <= SESSION_LAUNCH_BODY_BYTES);
  return body;
}
/** The closed body of one launch, consuming the exact retained preparation fingerprint. */
export function sessionLaunchBody(request: SessionLaunchRequest): string {
  require(request.version === 1 && canonicalUuid(request.operation_id) && canonicalUuid(request.launch_target_id) &&
    targetRevision(request.expected_target_revision) && canonicalUuid(request.preparation_operation_id) &&
    hex64(request.preparation_input_hash));
  const body = bodyWithRevision({ version: 1, operation_id: request.operation_id, launch_target_id: request.launch_target_id,
    preparation_operation_id: request.preparation_operation_id, preparation_input_hash: request.preparation_input_hash }, request.expected_target_revision);
  require(new TextEncoder().encode(body).length <= SESSION_LAUNCH_BODY_BYTES);
  return body;
}

/** The receipt answers exactly the operation and target the request named; a divergent receipt is a contract break. */
export function parseSessionPrepareReceipt(value: unknown, expected: { operationId: string; launchTargetId?: string;
  targetRevision?: TargetRevision; conversation?: ConversationLaunchMode | null }): SessionPrepareReceipt {
  const fields = ["version", "operation_id", "preparation_id", "launch_target_id", "target_revision", "input_hash", "expires_at", "audit_seq", "audit_hash", "replayed"];
  if (object(value) && Object.hasOwn(value, "conversation")) fields.push("conversation");
  closed(value, fields);
  const selected = Object.hasOwn(value, "conversation") ? parseConversationLaunchMode(value.conversation) : undefined;
  if (expected.conversation !== undefined) require(selected?.profile === expected.conversation?.profile &&
    selected?.protocol === expected.conversation?.protocol && selected?.client_revision === expected.conversation?.client_revision);
  require(value.version === 1 && canonicalUuid(value.operation_id) && value.operation_id === expected.operationId &&
    boundedText(value.preparation_id, 256) && canonicalUuid(value.launch_target_id) &&
    (expected.launchTargetId === undefined || value.launch_target_id === expected.launchTargetId) &&
    targetRevision(value.target_revision) && (expected.targetRevision === undefined || BigInt(value.target_revision) === BigInt(expected.targetRevision)) && hex64(value.input_hash) && instant(value.expires_at, 40) &&
    auditSeq(value.audit_seq) && hex64(value.audit_hash) && typeof value.replayed === "boolean");
  return { version: 1, operation_id: value.operation_id, preparation_id: value.preparation_id, launch_target_id: value.launch_target_id,
    target_revision: value.target_revision, input_hash: value.input_hash, expires_at: value.expires_at,
    audit_seq: value.audit_seq, audit_hash: value.audit_hash, replayed: value.replayed, ...(selected && { conversation: selected }) };
}
function conversation(value: unknown, expected: { sessionId: string; launchTargetId: string; targetRevision: TargetRevision }): SessionConversationBinding {
  closed(value, ["version", "tenant_id", "source_id", "session_id", "launch_target_id", "target_revision", "broker_id", "broker_incarnation",
    "worker_id", "attempt_id", "runtime_instance", "input_epoch", "provider", "protocol", "expires_at", "status"]);
  require(value.version === 1 && boundedText(value.tenant_id, 128) && boundedText(value.source_id, 256) &&
    boundedText(value.session_id, 256) && value.session_id === expected.sessionId && canonicalUuid(value.launch_target_id) &&
    value.launch_target_id === expected.launchTargetId && targetRevision(value.target_revision) && value.target_revision === expected.targetRevision &&
    nullableText(value.broker_id, 256) && nullableText(value.broker_incarnation, 256) && nullableText(value.worker_id, 256) &&
    nullableText(value.attempt_id, 256) && nullableText(value.runtime_instance, 256) && epochNumber(value.input_epoch) &&
    nullableText(value.provider, 128) && nullableText(value.protocol, 128) && instant(value.expires_at, 40) && value.status === "prepared");
  return { version: 1, tenant_id: value.tenant_id, source_id: value.source_id, session_id: value.session_id,
    launch_target_id: value.launch_target_id, target_revision: value.target_revision, broker_id: value.broker_id as string | null,
    broker_incarnation: value.broker_incarnation as string | null, worker_id: value.worker_id as string | null,
    attempt_id: value.attempt_id as string | null, runtime_instance: value.runtime_instance as string | null,
    input_epoch: value.input_epoch, provider: value.provider as string | null, protocol: value.protocol as string | null,
    expires_at: value.expires_at, status: "prepared" };
}
export function parseSessionLaunchReceipt(value: unknown, expected: { operationId: string; launchTargetId: string; targetRevision?: TargetRevision }): SessionLaunchReceipt {
  closed(value, ["version", "operation_id", "launch_id", "session_id", "launch_target_id", "target_revision", "preparation_operation_id",
    "preparation_id", "input_hash", "grant_revision", "grant_audit_seq", "grant_audit_hash", "audit_seq", "audit_hash", "conversation", "replayed"]);
  require(value.version === 1 && canonicalUuid(value.operation_id) && value.operation_id === expected.operationId &&
    boundedText(value.launch_id, 256) && boundedText(value.session_id, 256) && canonicalUuid(value.launch_target_id) &&
    value.launch_target_id === expected.launchTargetId && targetRevision(value.target_revision) &&
    (expected.targetRevision === undefined || BigInt(value.target_revision) === BigInt(expected.targetRevision)) && canonicalUuid(value.preparation_operation_id) && boundedText(value.preparation_id, 256) && hex64(value.input_hash) &&
    revisionNumber(value.grant_revision) && auditSeq(value.grant_audit_seq) && hex64(value.grant_audit_hash) &&
    auditSeq(value.audit_seq) && hex64(value.audit_hash) && typeof value.replayed === "boolean");
  const binding = conversation(value.conversation, { sessionId: value.session_id, launchTargetId: value.launch_target_id, targetRevision: value.target_revision });
  return { version: 1, operation_id: value.operation_id, launch_id: value.launch_id, session_id: value.session_id,
    launch_target_id: value.launch_target_id, target_revision: value.target_revision, preparation_operation_id: value.preparation_operation_id,
    preparation_id: value.preparation_id, input_hash: value.input_hash, grant_revision: value.grant_revision,
    grant_audit_seq: value.grant_audit_seq, grant_audit_hash: value.grant_audit_hash, audit_seq: value.audit_seq,
    audit_hash: value.audit_hash, conversation: binding, replayed: value.replayed };
}

export const sessionLaunchUrls = {
  targets(cursor: string | null, limit?: number) {
    const query = new URLSearchParams({ limit: pageLimit(limit) });
    if (cursor !== null) { require(targetCursor(cursor)); query.set("cursor", cursor); }
    return `/api/v1/human/owned/sessions/targets?${query}`;
  },
  prepare: () => "/api/v1/human/owned/sessions/prepare",
  launch: () => "/api/v1/human/owned/sessions/launch",
  preparation: (operationId: string) => { require(canonicalUuid(operationId)); return `/api/v1/human/owned/sessions/preparations/${operationId}`; },
};

/**
 * The journey is offered only by the catalogue of the selected context: prepare and launch are distinct mutations,
 * each revalidated by the control. A read-only context offers neither; a visible button is never an authorization.
 */
export function sessionLaunchOffers(context: HumanContext | null) {
  return { prepare: can(context, "session_launch_prepare"), launch: can(context, "session_launch") };
}
/** Whether the destination is offered at all: prepare is the entry of the journey. */
export function sessionLaunchAvailable(context: HumanContext | null): boolean {
  return can(context, "session_launch_prepare");
}
/** Every local validation problem on the opaque target reference (both fields checked together). */
export function targetReferenceProblems(launchTargetId: string, expectedRevision: string): ("target" | "revision")[] {
  const problems: ("target" | "revision")[] = [];
  if (!canonicalUuid(launchTargetId.trim())) problems.push("target");
  if (!/^[1-9][0-9]{0,18}$/.test(expectedRevision.trim()) || BigInt(expectedRevision.trim()) > 9223372036854775807n) problems.push("revision");
  return problems;
}
/** An opaque target reference is a canonical UUID plus a positive revision; the control resolves everything else. */
export function targetReferenceProblem(launchTargetId: string, expectedRevision: string): "target" | "revision" | null {
  return targetReferenceProblems(launchTargetId, expectedRevision)[0] ?? null;
}
export const TARGET_PROBLEM_TEXT: Readonly<Record<"target" | "revision", string>> = {
  target: "La cible doit être l’identifiant opaque (UUID) publié par le contrôle pour ce projet.",
  revision: "La révision attendue doit être un entier positif publié par le contrôle.",
};
/** A launch consumes the exact preparation it names; an expired preparation can no longer launch. */
export function preparationExpired(receipt: SessionPrepareReceipt, now: number): boolean {
  return Date.parse(receipt.expires_at) <= now;
}
