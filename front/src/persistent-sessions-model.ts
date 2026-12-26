// Pure fail-closed wire models for managed persistent container sessions
// (`/api/v1/human/persistent-sessions*`). Zero DOM, zero network, zero clock.
import { HumanContractError, boundedText, object, uuid } from "./human-model.ts";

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

const nonNegInt = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

const nonNilUuid = (value: unknown): value is string =>
  uuid(value) && value !== "00000000-0000-0000-0000-000000000000";

export type PersistentSessionStateV1 =
  | "starting"
  | "running"
  | "detached"
  | "stopping"
  | "stopped"
  | "revoked"
  | "expired"
  | "failed";

export interface PersistentContainerHardeningV1 {
  user_uid: number;
  user_gid: number;
  read_only_root_fs: boolean;
  cap_drop_all: boolean;
  no_new_privileges: boolean;
  pids_limit: number;
  memory_mb: number;
  cpus_millicores: number;
  tmpfs_size_mb: number;
}

export type PersistentEgressModeV1 =
  | { mode: "none" }
  | {
      mode: "controlled_internal";
      network_name: string;
      public_ca_volume?: string | null;
      egress_proxy_url?: string | null;
    };

export interface PersistentSessionRecordV1 {
  schema_version: string;
  session_id: string;
  tenant_id: string;
  owner_principal_id: string;
  mission_id: string | null;
  image_ref: string;
  container_name: string;
  workspace_volume: string;
  state: PersistentSessionStateV1;
  hardening: PersistentContainerHardeningV1;
  egress: PersistentEgressModeV1;
  created_at_ms: number;
  last_activity_at_ms: number;
  expires_at_ms: number;
  idle_timeout_secs: number;
  exec_count: number;
  checkpoint_count: number;
  termination_reason: string | null;
  terminated_at_ms: number | null;
}

export interface PersistentSessionCreateInputV1 {
  image_ref: string;
  hardening?: Partial<PersistentContainerHardeningV1>;
  egress?: PersistentEgressModeV1;
  absolute_ttl_secs?: number;
  idle_timeout_secs?: number;
  env?: Record<string, string>;
}

export interface PersistentSessionExecResultV1 {
  session_id: string;
  exec_seq: number;
  exit_code: number;
  stdout: string;
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  duration_ms: number;
}

export interface PersistentSessionCheckpointReceiptV1 {
  version: 1;
  checkpoint_id: string;
  session_id: string;
  tenant_id: string;
  created_at_ms: number;
  sha256: string;
  size_bytes: number;
}

export type AuditWriteStatusV1 = "durable" | "unavailable";

export interface PersistentSessionRevocationOutcomeV1 {
  record: PersistentSessionRecordV1;
  audit: AuditWriteStatusV1;
}

export interface PersistentSessionPageQueryV2 {
  activeCursor?: string | null;
  historyCursor?: string | null;
  activeLimit?: number;
  historyLimit?: number;
  maxBytes?: number;
}

export interface PersistentSessionSegmentV2 {
  items: PersistentSessionRecordV1[];
  has_more: boolean;
  next_cursor: string | null;
}

export interface PersistentSessionPageResponseV2 {
  version: 2;
  max_bytes: number;
  active: PersistentSessionSegmentV2;
  history: PersistentSessionSegmentV2;
}

export const PERSISTENT_SESSIONS_MAX_PAGE_ITEMS = 200;
export const PERSISTENT_SESSIONS_MAX_PAGE_BYTES = 262_144;
export const PERSISTENT_SESSIONS_MIN_PAGE_BYTES = 4_096;

export const DEFAULT_PERSISTENT_HARDENING: Readonly<PersistentContainerHardeningV1> = Object.freeze({
  user_uid: 1000,
  user_gid: 1000,
  read_only_root_fs: true,
  cap_drop_all: true,
  no_new_privileges: true,
  pids_limit: 128,
  memory_mb: 512,
  cpus_millicores: 1000,
  tmpfs_size_mb: 64,
});

const STATES = new Set<string>([
  "starting",
  "running",
  "detached",
  "stopping",
  "stopped",
  "revoked",
  "expired",
  "failed",
]);

export const persistentSessionUrls = {
  list: () => "/api/v1/human/persistent-sessions",
  pages: (query?: PersistentSessionPageQueryV2) => {
    requireContract(query?.activeLimit !== 0 || query?.historyLimit !== 0);
    const params = new URLSearchParams();
    if (query?.activeCursor) {
      requireContract(boundedText(query.activeCursor, 2048));
      params.set("active_cursor", query.activeCursor);
    }
    if (query?.historyCursor) {
      requireContract(boundedText(query.historyCursor, 2048));
      params.set("history_cursor", query.historyCursor);
    }
    if (query?.activeLimit !== undefined) {
      requireContract(nonNegInt(query.activeLimit) && query.activeLimit <= PERSISTENT_SESSIONS_MAX_PAGE_ITEMS);
      params.set("active_limit", String(query.activeLimit));
    }
    if (query?.historyLimit !== undefined) {
      requireContract(nonNegInt(query.historyLimit) && query.historyLimit <= PERSISTENT_SESSIONS_MAX_PAGE_ITEMS);
      params.set("history_limit", String(query.historyLimit));
    }
    if (query?.maxBytes !== undefined) {
      requireContract(
        nonNegInt(query.maxBytes) &&
          query.maxBytes >= PERSISTENT_SESSIONS_MIN_PAGE_BYTES &&
          query.maxBytes <= PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
      );
      params.set("max_bytes", String(query.maxBytes));
    }
    const qs = params.toString();
    return qs ? `/api/v1/human/persistent-sessions/pages?${qs}` : "/api/v1/human/persistent-sessions/pages";
  },
  create: () => "/api/v1/human/persistent-sessions",
  item: (sessionId: string) => {
    requireContract(nonNilUuid(sessionId));
    return `/api/v1/human/persistent-sessions/${sessionId}`;
  },
  action: (sessionId: string, action: "exec" | "checkpoint" | "detach" | "attach" | "stop" | "revoke") => {
    requireContract(nonNilUuid(sessionId));
    return `/api/v1/human/persistent-sessions/${sessionId}/${action}`;
  },
};

function parseHardening(value: unknown): PersistentContainerHardeningV1 {
  closed(value, [
    "user_uid",
    "user_gid",
    "read_only_root_fs",
    "cap_drop_all",
    "no_new_privileges",
    "pids_limit",
    "memory_mb",
    "cpus_millicores",
    "tmpfs_size_mb",
  ]);
  requireContract(
    nonNegInt(value.user_uid) &&
      nonNegInt(value.user_gid) &&
      typeof value.read_only_root_fs === "boolean" &&
      typeof value.cap_drop_all === "boolean" &&
      typeof value.no_new_privileges === "boolean" &&
      nonNegInt(value.pids_limit) &&
      nonNegInt(value.memory_mb) &&
      nonNegInt(value.cpus_millicores) &&
      nonNegInt(value.tmpfs_size_mb),
  );
  return {
    user_uid: value.user_uid as number,
    user_gid: value.user_gid as number,
    read_only_root_fs: value.read_only_root_fs as boolean,
    cap_drop_all: value.cap_drop_all as boolean,
    no_new_privileges: value.no_new_privileges as boolean,
    pids_limit: value.pids_limit as number,
    memory_mb: value.memory_mb as number,
    cpus_millicores: value.cpus_millicores as number,
    tmpfs_size_mb: value.tmpfs_size_mb as number,
  };
}

function parseEgress(value: unknown): PersistentEgressModeV1 {
  requireContract(object(value) && typeof value.mode === "string");
  if (value.mode === "none") {
    closed(value, ["mode"]);
    return { mode: "none" };
  }
  if (value.mode === "controlled_internal") {
    closed(value, ["mode", "network_name"], ["public_ca_volume", "egress_proxy_url"]);
    requireContract(boundedText(value.network_name, 128));
    return {
      mode: "controlled_internal",
      network_name: value.network_name as string,
      public_ca_volume: (value.public_ca_volume as string | null | undefined) ?? null,
      egress_proxy_url: (value.egress_proxy_url as string | null | undefined) ?? null,
    };
  }
  throw new HumanContractError();
}

export function parsePersistentSessionRecord(value: unknown): PersistentSessionRecordV1 {
  closed(value, [
    "schema_version",
    "session_id",
    "tenant_id",
    "owner_principal_id",
    "mission_id",
    "image_ref",
    "container_name",
    "workspace_volume",
    "state",
    "hardening",
    "egress",
    "created_at_ms",
    "last_activity_at_ms",
    "expires_at_ms",
    "idle_timeout_secs",
    "exec_count",
    "checkpoint_count",
    "termination_reason",
    "terminated_at_ms",
  ]);
  requireContract(
    boundedText(value.schema_version, 64) &&
      nonNilUuid(value.session_id) &&
      boundedText(value.tenant_id, 128) &&
      boundedText(value.owner_principal_id, 256) &&
      (value.mission_id === null || nonNilUuid(value.mission_id)) &&
      boundedText(value.image_ref, 256) &&
      boundedText(value.container_name, 256) &&
      boundedText(value.workspace_volume, 256) &&
      typeof value.state === "string" &&
      STATES.has(value.state) &&
      typeof value.created_at_ms === "number" &&
      typeof value.last_activity_at_ms === "number" &&
      typeof value.expires_at_ms === "number" &&
      nonNegInt(value.idle_timeout_secs) &&
      nonNegInt(value.exec_count) &&
      nonNegInt(value.checkpoint_count) &&
      (value.termination_reason === null || boundedText(value.termination_reason, 512)) &&
      (value.terminated_at_ms === null || typeof value.terminated_at_ms === "number"),
  );
  return {
    schema_version: value.schema_version as string,
    session_id: value.session_id as string,
    tenant_id: value.tenant_id as string,
    owner_principal_id: value.owner_principal_id as string,
    mission_id: value.mission_id as string | null,
    image_ref: value.image_ref as string,
    container_name: value.container_name as string,
    workspace_volume: value.workspace_volume as string,
    state: value.state as PersistentSessionStateV1,
    hardening: parseHardening(value.hardening),
    egress: parseEgress(value.egress),
    created_at_ms: value.created_at_ms as number,
    last_activity_at_ms: value.last_activity_at_ms as number,
    expires_at_ms: value.expires_at_ms as number,
    idle_timeout_secs: value.idle_timeout_secs as number,
    exec_count: value.exec_count as number,
    checkpoint_count: value.checkpoint_count as number,
    termination_reason: value.termination_reason as string | null,
    terminated_at_ms: value.terminated_at_ms as number | null,
  };
}

export function parsePersistentSessionList(value: unknown): PersistentSessionRecordV1[] {
  closed(value, ["version", "sessions"]);
  requireContract(value.version === 1 && Array.isArray(value.sessions) && value.sessions.length <= 200);
  return value.sessions.map(parsePersistentSessionRecord);
}

function parsePersistentSessionSegmentV2(value: unknown): PersistentSessionSegmentV2 {
  closed(value, ["items", "has_more", "next_cursor"]);
  requireContract(
    Array.isArray(value.items) &&
      value.items.length <= PERSISTENT_SESSIONS_MAX_PAGE_ITEMS &&
      typeof value.has_more === "boolean" &&
      (value.next_cursor === null || boundedText(value.next_cursor, 2048)),
  );
  // Fail-closed continuation invariant (FIAB-046): never accept silent truncation or dropped cursor.
  requireContract(value.has_more === (value.next_cursor !== null));
  requireContract(!value.has_more || value.items.length > 0);
  return {
    items: value.items.map(parsePersistentSessionRecord),
    has_more: value.has_more,
    next_cursor: value.next_cursor as string | null,
  };
}

export function parsePersistentSessionPage(value: unknown): PersistentSessionPageResponseV2 {
  closed(value, ["version", "max_bytes", "active", "history"]);
  requireContract(
    value.version === 2 &&
      nonNegInt(value.max_bytes) &&
      value.max_bytes >= PERSISTENT_SESSIONS_MIN_PAGE_BYTES &&
      value.max_bytes <= PERSISTENT_SESSIONS_MAX_PAGE_BYTES,
  );
  return {
    version: 2,
    max_bytes: value.max_bytes as number,
    active: parsePersistentSessionSegmentV2(value.active),
    history: parsePersistentSessionSegmentV2(value.history),
  };
}

export function persistentSessionCreateBody(input: PersistentSessionCreateInputV1): string {
  const image = input.image_ref.trim();
  requireContract(
    boundedText(image, 256) &&
      !image.startsWith("-") &&
      !/[\s\x00-\x1f]/.test(image),
  );
  const hardening: PersistentContainerHardeningV1 = {
    ...DEFAULT_PERSISTENT_HARDENING,
    ...(input.hardening ?? {}),
  };
  // Enforce non-negotiable hardening flags client-side too before submission.
  requireContract(
    hardening.user_uid > 0 &&
      hardening.user_gid > 0 &&
      hardening.read_only_root_fs &&
      hardening.cap_drop_all &&
      hardening.no_new_privileges,
  );
  return JSON.stringify({
    image_ref: image,
    hardening,
    egress: input.egress ?? { mode: "none" },
    absolute_ttl_secs: input.absolute_ttl_secs ?? 3600,
    idle_timeout_secs: input.idle_timeout_secs ?? 900,
    env: input.env ?? {},
  });
}

/** Splits a command line into structured argv tokens; returns null on unclosed quotes. */
export function tokenizeStructuredArgv(input: string): string[] | null {
  const args: string[] = [];
  let cur = "";
  let started = false;
  let quote: "'" | '"' | null = null;
  for (const ch of input) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      started = true;
    } else if (/\s/.test(ch)) {
      if (started) {
        args.push(cur);
        cur = "";
        started = false;
      }
    } else {
      cur += ch;
      started = true;
    }
  }
  if (quote) return null;
  if (started) args.push(cur);
  return args;
}

export function persistentSessionExecBody(argv: string[], workdir = "/workspace", timeoutSecs = 60): string {
  requireContract(
    Array.isArray(argv) &&
      argv.length >= 1 &&
      argv.length <= 64 &&
      argv.every((arg) => typeof arg === "string" && arg.length <= 4096) &&
      !!argv[0]?.trim() &&
      boundedText(workdir, 256) &&
      nonNegInt(timeoutSecs) &&
      timeoutSecs >= 1 &&
      timeoutSecs <= 600,
  );
  return JSON.stringify({ argv, workdir, timeout_secs: timeoutSecs });
}

export function parsePersistentSessionExecResult(value: unknown): PersistentSessionExecResultV1 {
  closed(value, [
    "session_id",
    "exec_seq",
    "exit_code",
    "stdout",
    "stderr",
    "stdout_truncated",
    "stderr_truncated",
    "duration_ms",
  ]);
  requireContract(
    nonNilUuid(value.session_id) &&
      nonNegInt(value.exec_seq) &&
      typeof value.exit_code === "number" &&
      Number.isInteger(value.exit_code) &&
      typeof value.stdout === "string" &&
      typeof value.stderr === "string" &&
      typeof value.stdout_truncated === "boolean" &&
      typeof value.stderr_truncated === "boolean" &&
      nonNegInt(value.duration_ms),
  );
  return {
    session_id: value.session_id as string,
    exec_seq: value.exec_seq as number,
    exit_code: value.exit_code as number,
    stdout: value.stdout as string,
    stderr: value.stderr as string,
    stdout_truncated: value.stdout_truncated as boolean,
    stderr_truncated: value.stderr_truncated as boolean,
    duration_ms: value.duration_ms as number,
  };
}

export function parsePersistentSessionCheckpoint(value: unknown): PersistentSessionCheckpointReceiptV1 {
  closed(value, ["version", "checkpoint_id", "session_id", "tenant_id", "created_at_ms", "sha256", "size_bytes"]);
  requireContract(
    value.version === 1 &&
      nonNilUuid(value.checkpoint_id) &&
      nonNilUuid(value.session_id) &&
      boundedText(value.tenant_id, 128) &&
      typeof value.created_at_ms === "number" &&
      boundedText(value.sha256, 128) &&
      nonNegInt(value.size_bytes),
  );
  return {
    version: 1,
    checkpoint_id: value.checkpoint_id as string,
    session_id: value.session_id as string,
    tenant_id: value.tenant_id as string,
    created_at_ms: value.created_at_ms as number,
    sha256: value.sha256 as string,
    size_bytes: value.size_bytes as number,
  };
}

export function parsePersistentSessionRevocationOutcome(value: unknown): PersistentSessionRevocationOutcomeV1 {
  closed(value, ["record", "audit"]);
  requireContract(value.audit === "durable" || value.audit === "unavailable");
  return {
    record: parsePersistentSessionRecord(value.record),
    audit: value.audit as AuditWriteStatusV1,
  };
}
