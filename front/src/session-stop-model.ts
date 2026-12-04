// Strict wire model of the nominative session STOP route:
// POST /api/v1/human/owned/sessions/{session_id}/stop (src/control/session_stop.rs).
// Pure: no DOM, no CSS, no network, no clock.
import { HumanContractError, object, uuid } from "./human-model.ts";

function require(condition: unknown): asserts condition { if (!condition) throw new HumanContractError(); }
function closed(value: unknown, fields: readonly string[]): asserts value is Record<string, unknown> {
  require(object(value) && Object.keys(value).length === fields.length && fields.every((field) => Object.hasOwn(value, field)));
}
const hex64 = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const canonicalUuid = (value: unknown): value is string =>
  uuid(value) && value === value.toLowerCase() && value !== "00000000-0000-0000-0000-000000000000";
const positiveAuditSeq = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0;

/** Upper bound of one STOP body, matching Rust `SESSION_STOP_BODY_MAX_BYTES`. */
export const SESSION_STOP_BODY_BYTES = 1024;

/** Exact wire body of `POST /api/v1/human/owned/sessions/{session_id}/stop` (`SessionStopRequestV1`). */
export interface SessionStopRequest {
  version: 1;
  operation_id: string;
}

/** Right under which the committed STOP was requested (`SessionStopBasisV1`). */
export type SessionStopBasis = "owner" | "stop_session";

/** Durable STOP receipt (`SessionStopReceiptV1`). A replay returns the first STOP's committed values. */
export interface SessionStopReceipt {
  version: 1;
  operation_id: string;
  stop_id: string;
  session_id: string;
  launch_operation_id: string;
  basis: SessionStopBasis;
  audit_seq: number;
  audit_hash: string;
  replayed: boolean;
}

export function sessionStopUrl(sessionId: string): string {
  require(canonicalUuid(sessionId));
  return `/api/v1/human/owned/sessions/${sessionId}/stop`;
}

export function sessionStopBody(request: SessionStopRequest): string {
  require(request.version === 1 && canonicalUuid(request.operation_id));
  const body = JSON.stringify({ version: 1, operation_id: request.operation_id });
  require(new TextEncoder().encode(body).length <= SESSION_STOP_BODY_BYTES);
  return body;
}

/**
 * Validates `SessionStopReceiptV1` fail-closed. On a fresh STOP (`replayed === false`), `operation_id` must match
 * the sent `operationId`; on a replay (`replayed === true`), Rust returns the first committed STOP's `operation_id`.
 */
export function parseSessionStopReceipt(
  value: unknown,
  expected: { operationId: string; sessionId: string },
): SessionStopReceipt {
  closed(value, [
    "version",
    "operation_id",
    "stop_id",
    "session_id",
    "launch_operation_id",
    "basis",
    "audit_seq",
    "audit_hash",
    "replayed",
  ]);
  require(
    value.version === 1 &&
      canonicalUuid(value.operation_id) &&
      typeof value.replayed === "boolean" &&
      (value.replayed || value.operation_id === expected.operationId) &&
      uuid(value.stop_id) &&
      canonicalUuid(value.session_id) &&
      value.session_id === expected.sessionId &&
      canonicalUuid(value.launch_operation_id) &&
      (value.basis === "owner" || value.basis === "stop_session") &&
      positiveAuditSeq(value.audit_seq) &&
      hex64(value.audit_hash),
  );
  return {
    version: 1,
    operation_id: value.operation_id,
    stop_id: value.stop_id,
    session_id: value.session_id,
    launch_operation_id: value.launch_operation_id,
    basis: value.basis,
    audit_seq: value.audit_seq,
    audit_hash: value.audit_hash,
    replayed: value.replayed,
  };
}
