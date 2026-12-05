// Inspect only the nominative message POST. The raw body stays in memory.
import { createHash } from "node:crypto";

const digest = value => createHash("sha256").update(value).digest("hex");
const limit = 8192;
const leading = "Vérifie la réception";
const trailing = ".";
export const escapedInstruction = leading + "\t".repeat(limit - Buffer.byteLength(leading + trailing)) + trailing;

export function messageScopeDigest(sessionId, epoch, operationId) {
  return digest(JSON.stringify([sessionId, epoch, operationId]));
}

export function measureEscapedPost(raw, sessionId, epoch) {
  if (!Buffer.isBuffer(raw) || raw.length <= 16 * 1024 || raw.length > 50_176)
    throw new Error("MESSAGE_JSON_SIZE_OUTSIDE_RECIPE");
  let body;
  try { body = JSON.parse(raw.toString("utf8")); } catch { throw new Error("MESSAGE_JSON_INVALID"); }
  if (body?.version !== 1 || body.session_id !== sessionId || body.expected_input_epoch !== epoch ||
    body.content !== escapedInstruction || Buffer.byteLength(body.content) !== limit ||
    !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(body.operation_id))
    throw new Error("MESSAGE_BODY_OR_SCOPE_CHANGED");
  return {
    content_utf8_bytes: Buffer.byteLength(body.content), content_sha256: digest(body.content),
    json_bytes: raw.length, json_sha256: digest(raw),
    scope_sha256: messageScopeDigest(sessionId, epoch, body.operation_id),
    expected_receipt_content_hash: digest("ai-guard:session-message-content:v1\0" + JSON.stringify(body.content)),
  };
}
