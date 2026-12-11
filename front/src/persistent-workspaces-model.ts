import { HumanContractError, object, uuid } from "./human-model.ts";

export type PersistentWorkspaceStateV1 =
  | "PROVISIONING"
  | "RUNNING"
  | "PAUSED"
  | "STOPPED"
  | "KILLED"
  | "ERROR";

export type PersistentWorkspaceRuntimeKindV1 = "docker" | "kubernetes";
export type PersistentWorkspaceRuntimeObservationV1 = "unknown" | "paused" | "absent";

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
  owner_principal_id: string;
  owner_display_name: string;
  label: string;
  state: PersistentWorkspaceStateV1;
  runtime_observation: PersistentWorkspaceRuntimeObservationV1;
  generation: number;
  runtime_kind: PersistentWorkspaceRuntimeKindV1;
  image_digest: string;
  image_ref: string;
  volume_name: string;
  workload_name: string;
  ui_base_path: string;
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
  runtime_observation: "absent";
  volume_removed: boolean;
  ui_sessions_revoked: number;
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
const OBSERVATIONS = new Set<PersistentWorkspaceRuntimeObservationV1>(["unknown", "paused", "absent"]);

export const persistentWorkspaceUrls = {
  list: () => "/api/v1/human/persistent-workspaces",
  action: (workspaceId: string, action: "pause" | "kill") => {
    if (!uuid(workspaceId)) throw new HumanContractError();
    return `/api/v1/human/persistent-workspaces/${workspaceId}/${action}`;
  },
};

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
    typeof value.runtime_observation !== "string" ||
    !OBSERVATIONS.has(value.runtime_observation as PersistentWorkspaceRuntimeObservationV1) ||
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
    owner_principal_id: value.owner_principal_id,
    owner_display_name: value.owner_display_name,
    label: value.label,
    state: value.state as PersistentWorkspaceStateV1,
    runtime_observation: value.runtime_observation as PersistentWorkspaceRuntimeObservationV1,
    generation: value.generation,
    runtime_kind: value.runtime_kind as PersistentWorkspaceRuntimeKindV1,
    image_digest: value.image_digest,
    image_ref: value.image_ref,
    volume_name: value.volume_name,
    workload_name: value.workload_name,
    ui_base_path: value.ui_base_path,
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
    value.state !== "KILLED" ||
    value.runtime_observation !== "absent" ||
    typeof value.volume_removed !== "boolean" ||
    typeof value.ui_sessions_revoked !== "number"
  ) {
    throw new HumanContractError();
  }
  return {
    schema_version: value.schema_version,
    workspace_id: value.workspace_id,
    state: value.state as PersistentWorkspaceStateV1,
    runtime_observation: value.runtime_observation,
    volume_removed: value.volume_removed,
    ui_sessions_revoked: value.ui_sessions_revoked,
  };
}

export function formatWorkspaceResourcesSummary(resources: PersistentWorkspaceResourcesV1): string {
  const cpu = (resources.cpu_millicores / 1000).toFixed(resources.cpu_millicores % 1000 === 0 ? 0 : 1);
  const ram =
    resources.memory_mib >= 1024
      ? `${(resources.memory_mib / 1024).toFixed(resources.memory_mib % 1024 === 0 ? 0 : 1)} GiB`
      : `${resources.memory_mib} MiB`;
  return `${cpu} vCPU · ${ram} · ${resources.storage_gib} GiB`;
}
