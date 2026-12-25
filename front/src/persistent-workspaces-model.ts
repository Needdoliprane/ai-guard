import { HumanContractError, object, uuid } from "./human-model.ts";

export type PersistentWorkspaceStateV1 =
  | "PROVISIONING"
  | "RUNNING"
  | "PAUSED"
  | "STOPPED"
  | "KILLED"
  | "ERROR";

export type PersistentWorkspaceRuntimeKindV1 = "docker" | "kubernetes";

export interface PersistentWorkspaceResourcesV1 {
  cpu_millicores: number;
  memory_mib: number;
  storage_gib: number;
  pids_limit: number;
}

export interface PersistentWorkspaceRecordV1 {
  schema_version: string;
  workspace_id: string;
  installation_id: string;
  tenant_id: string;
  data_workspace_id?: string;
  data_workspace_slug?: string;
  owner_principal_id: string;
  owner_display_name: string;
  label: string;
  state: PersistentWorkspaceStateV1;
  generation: number;
  runtime_kind: PersistentWorkspaceRuntimeKindV1;
  image_digest: string;
  image_ref: string;
  volume_name: string;
  workload_name: string;
  ui_base_path: string;
  ui_origin?: string;
  resources: PersistentWorkspaceResourcesV1;
  idle_sleep_secs: number;
  ttl_secs: number;
  latest_checkpoint_sha256?: string;
  latest_checkpoint_bytes?: number;
  storage_bytes_used: number;
  created_at: number;
  updated_at: number;
  last_active_at: number;
  expires_at: number;
  killed_at?: number;
  kill_reason?: string;
}

export interface PersistentWorkspaceDeleteResponseV1 {
  schema_version: string;
  workspace_id: string;
  state: PersistentWorkspaceStateV1;
  volume_removed: boolean;
  volume_erasure_status?: "deleted" | "retained_or_purge_pending" | "not_requested";
  ui_sessions_revoked: number;
}

export interface DataWorkspaceKillSwitchResponseV1 {
  schema_version: string;
  tenant_id: string;
  data_workspace_id: string;
  revocation_id: string;
  revoked_mission_ids: string[];
  affected_operation_ids: string[];
  killed_persistent_workspace_ids: string[];
  ui_sessions_revoked: number;
  cleanup_confirmed: boolean;
}

const STATES = new Set<PersistentWorkspaceStateV1>([
  "PROVISIONING",
  "RUNNING",
  "PAUSED",
  "STOPPED",
  "KILLED",
  "ERROR",
]);

const RUNTIMES = new Set<PersistentWorkspaceRuntimeKindV1>(["docker", "kubernetes"]);

export interface PersistentWorkspaceUiTicketResponseV1 {
  schema_version: string;
  workspace_id: string;
  ticket: string;
  expires_at: number;
  ui_base_path: string;
  ui_origin?: string;
}

export const persistentWorkspaceUrls = {
  list: (dataWorkspaceId?: string) => {
    if (dataWorkspaceId !== undefined) {
      if (!uuid(dataWorkspaceId)) throw new HumanContractError();
      return `/api/v1/human/persistent-workspaces?data_workspace_id=${dataWorkspaceId}`;
    }
    return "/api/v1/human/persistent-workspaces";
  },
  action: (workspaceId: string, action: "pause" | "kill" | "ui-ticket") => {
    if (!uuid(workspaceId)) throw new HumanContractError();
    return `/api/v1/human/persistent-workspaces/${workspaceId}/${action}`;
  },
  killDataWorkspace: (dataWorkspaceId: string) => {
    if (!uuid(dataWorkspaceId)) throw new HumanContractError();
    return `/api/v1/human/data-workspaces/${dataWorkspaceId}/kill-switch`;
  },
};

function parseOptionalUiOrigin(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new HumanContractError();
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new HumanContractError();
  }
  const isLoopback =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "[::1]";
  if (
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname !== "/" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) ||
    value.replace(/\/$/, "") !== parsed.origin
  ) {
    throw new HumanContractError();
  }
  return parsed.origin;
}

export function parsePersistentWorkspaceRecord(value: unknown): PersistentWorkspaceRecordV1 {
  if (!object(value)) throw new HumanContractError();
  if (
    value.schema_version !== "aifm.persistent-workspace.v1" ||
    typeof value.workspace_id !== "string" ||
    !uuid(value.workspace_id) ||
    typeof value.installation_id !== "string" ||
    !uuid(value.installation_id) ||
    typeof value.tenant_id !== "string" ||
    !uuid(value.tenant_id) ||
    typeof value.owner_principal_id !== "string" ||
    typeof value.owner_display_name !== "string" ||
    typeof value.label !== "string" ||
    typeof value.state !== "string" ||
    !STATES.has(value.state as PersistentWorkspaceStateV1) ||
    typeof value.generation !== "number" ||
    typeof value.runtime_kind !== "string" ||
    !RUNTIMES.has(value.runtime_kind as PersistentWorkspaceRuntimeKindV1) ||
    typeof value.image_digest !== "string" ||
    typeof value.image_ref !== "string" ||
    typeof value.volume_name !== "string" ||
    typeof value.workload_name !== "string" ||
    typeof value.ui_base_path !== "string" ||
    !object(value.resources) ||
    typeof value.resources.cpu_millicores !== "number" ||
    typeof value.resources.memory_mib !== "number" ||
    typeof value.resources.storage_gib !== "number" ||
    typeof value.resources.pids_limit !== "number" ||
    typeof value.idle_sleep_secs !== "number" ||
    typeof value.ttl_secs !== "number" ||
    typeof value.storage_bytes_used !== "number" ||
    typeof value.created_at !== "number" ||
    typeof value.updated_at !== "number" ||
    typeof value.last_active_at !== "number" ||
    typeof value.expires_at !== "number"
  ) {
    throw new HumanContractError();
  }
  return {
    schema_version: value.schema_version,
    workspace_id: value.workspace_id,
    installation_id: value.installation_id,
    tenant_id: value.tenant_id,
    data_workspace_id:
      typeof value.data_workspace_id === "string" && uuid(value.data_workspace_id)
        ? value.data_workspace_id
        : undefined,
    data_workspace_slug:
      typeof value.data_workspace_slug === "string" && value.data_workspace_slug.length <= 64
        ? value.data_workspace_slug
        : undefined,
    owner_principal_id: value.owner_principal_id,
    owner_display_name: value.owner_display_name,
    label: value.label,
    state: value.state as PersistentWorkspaceStateV1,
    generation: value.generation,
    runtime_kind: value.runtime_kind as PersistentWorkspaceRuntimeKindV1,
    image_digest: value.image_digest,
    image_ref: value.image_ref,
    volume_name: value.volume_name,
    workload_name: value.workload_name,
    ui_base_path: value.ui_base_path,
    ui_origin: parseOptionalUiOrigin(value.ui_origin),
    resources: {
      cpu_millicores: value.resources.cpu_millicores,
      memory_mib: value.resources.memory_mib,
      storage_gib: value.resources.storage_gib,
      pids_limit: value.resources.pids_limit,
    },
    idle_sleep_secs: value.idle_sleep_secs,
    ttl_secs: value.ttl_secs,
    latest_checkpoint_sha256:
      typeof value.latest_checkpoint_sha256 === "string"
        ? value.latest_checkpoint_sha256
        : undefined,
    latest_checkpoint_bytes:
      typeof value.latest_checkpoint_bytes === "number"
        ? value.latest_checkpoint_bytes
        : undefined,
    storage_bytes_used: value.storage_bytes_used,
    created_at: value.created_at,
    updated_at: value.updated_at,
    last_active_at: value.last_active_at,
    expires_at: value.expires_at,
    killed_at: typeof value.killed_at === "number" ? value.killed_at : undefined,
    kill_reason: typeof value.kill_reason === "string" ? value.kill_reason : undefined,
  };
}

export function parsePersistentWorkspaceList(value: unknown): PersistentWorkspaceRecordV1[] {
  if (!object(value) || value.schema_version !== "aifm.persistent-workspace.v1" || !Array.isArray(value.items)) {
    throw new HumanContractError();
  }
  return value.items.map(parsePersistentWorkspaceRecord);
}

export function parsePersistentWorkspaceDeleteResponse(
  value: unknown,
): PersistentWorkspaceDeleteResponseV1 {
  if (
    !object(value) ||
    value.schema_version !== "aifm.persistent-workspace.v1" ||
    typeof value.workspace_id !== "string" ||
    !uuid(value.workspace_id) ||
    typeof value.state !== "string" ||
    !STATES.has(value.state as PersistentWorkspaceStateV1) ||
    typeof value.volume_removed !== "boolean" ||
    typeof value.ui_sessions_revoked !== "number"
  ) {
    throw new HumanContractError();
  }
  const erasureStatus =
    value.volume_erasure_status === "deleted" ||
    value.volume_erasure_status === "retained_or_purge_pending" ||
    value.volume_erasure_status === "not_requested"
      ? value.volume_erasure_status
      : undefined;
  return {
    schema_version: value.schema_version,
    workspace_id: value.workspace_id,
    state: value.state as PersistentWorkspaceStateV1,
    volume_removed: value.volume_removed,
    volume_erasure_status: erasureStatus,
    ui_sessions_revoked: value.ui_sessions_revoked,
  };
}

export function parseDataWorkspaceKillSwitchResponse(
  value: unknown,
): DataWorkspaceKillSwitchResponseV1 {
  if (
    !object(value) ||
    value.schema_version !== "ai-guard.data-workspace-kill-switch.v1" ||
    typeof value.tenant_id !== "string" ||
    !uuid(value.tenant_id) ||
    typeof value.data_workspace_id !== "string" ||
    !uuid(value.data_workspace_id) ||
    typeof value.revocation_id !== "string" ||
    !Array.isArray(value.revoked_mission_ids) ||
    !Array.isArray(value.affected_operation_ids) ||
    !Array.isArray(value.killed_persistent_workspace_ids) ||
    typeof value.ui_sessions_revoked !== "number" ||
    typeof value.cleanup_confirmed !== "boolean"
  ) {
    throw new HumanContractError();
  }
  return {
    schema_version: value.schema_version,
    tenant_id: value.tenant_id,
    data_workspace_id: value.data_workspace_id,
    revocation_id: value.revocation_id,
    revoked_mission_ids: value.revoked_mission_ids.filter((id): id is string => typeof id === "string"),
    affected_operation_ids: value.affected_operation_ids.filter((id): id is string => typeof id === "string"),
    killed_persistent_workspace_ids: value.killed_persistent_workspace_ids.filter(
      (id): id is string => typeof id === "string",
    ),
    ui_sessions_revoked: value.ui_sessions_revoked,
    cleanup_confirmed: value.cleanup_confirmed,
  };
}

export function parsePersistentWorkspaceUiTicketResponse(
  value: unknown,
): PersistentWorkspaceUiTicketResponseV1 {
  if (
    !object(value) ||
    value.schema_version !== "aifm.persistent-workspace.v1" ||
    typeof value.workspace_id !== "string" ||
    !uuid(value.workspace_id) ||
    typeof value.ticket !== "string" ||
    value.ticket.length === 0 ||
    typeof value.expires_at !== "number" ||
    typeof value.ui_base_path !== "string" ||
    !value.ui_base_path.startsWith("/ui-proxy/workspaces/")
  ) {
    throw new HumanContractError();
  }
  const ui_origin = parseOptionalUiOrigin(value.ui_origin);
  return {
    schema_version: value.schema_version,
    workspace_id: value.workspace_id,
    ticket: value.ticket,
    expires_at: value.expires_at,
    ui_base_path: value.ui_base_path,
    ...(ui_origin ? { ui_origin } : {}),
  };
}

export function formatWorkspaceResourcesSummary(
  resources: PersistentWorkspaceResourcesV1,
  locale: "fr" | "en" = "en",
): string {
  const cpu = (resources.cpu_millicores / 1000).toLocaleString(locale === "fr" ? "fr-FR" : "en-US", {
    useGrouping: false, maximumFractionDigits: 3,
  });
  const gib = locale === "fr" ? "Gio" : "GiB";
  const ram = resources.memory_mib % 1024 === 0
    ? `${resources.memory_mib / 1024} ${gib}`
    : `${resources.memory_mib} ${locale === "fr" ? "Mio" : "MiB"}`;
  return `${cpu} vCPU · ${ram} · ${resources.storage_gib} ${gib}`;
}
