import { HumanContractError, object, uuid } from "./human-model.ts";

export type EphemeralSandboxDisplayStatusV1 =
  | "PROVISIONING"
  | "RUNNING"
  | "AWAITING_APPROVAL"
  | "RESUMING"
  | "DESTROYING"
  | "DESTROYED";

export interface EphemeralSandboxIsolationV1 {
  egress_blocked: boolean;
  egress_policy: string;
  zero_secret_c14_relay: boolean;
  non_root_readonly_rootfs: boolean;
  runtime_class?: string;
  namespace: string;
  cluster_id: string;
}

export interface EphemeralSandboxApprovalCheckpointV1 {
  approval_request_id: string;
  approval_digest: string;
  checkpoint_sha256: string;
  checkpoint_generation: number;
  approval_expires_at?: number;
  pod1_uid?: string;
  pod1_destruction_confirmed: boolean;
  suspended_at: number;
}

export interface EphemeralSandboxViewV1 {
  operation_id: string;
  mission_id: string;
  workflow: string;
  profile: string;
  execution_mode?: string;
  display_status: EphemeralSandboxDisplayStatusV1;
  raw_state: string;
  generation: number;
  policy_generation: number;
  isolation: EphemeralSandboxIsolationV1;
  residual_pods: number;
  terminal: boolean;
  cleanup_confirmed: boolean;
  resources_absent: boolean;
  quota_held: boolean;
  terminal_reason?: string;
  revocation_reason?: string;
  created_at: number;
  observed_at: number;
  expires_at: number;
  revoked_at?: number;
  approval_checkpoint?: EphemeralSandboxApprovalCheckpointV1;
  resumed_from_operation_id?: string;
  previous_pod_uid?: string;
  pod_name?: string;
  pod_uid?: string;
  job_name: string;
  job_uid?: string;
  data_workspace_id?: string;
  data_workspace_slug?: string;
}

export interface EphemeralSandboxListResponseV1 {
  schema_version: string;
  enabled: boolean;
  active_count: number;
  awaiting_approval_count: number;
  destroyed_count: number;
  residual_pods_total: number;
  items: EphemeralSandboxViewV1[];
}

const DISPLAY_STATUSES = new Set<EphemeralSandboxDisplayStatusV1>([
  "PROVISIONING",
  "RUNNING",
  "AWAITING_APPROVAL",
  "RESUMING",
  "DESTROYING",
  "DESTROYED",
]);

export const EPHEMERAL_SANDBOX_STAGES: readonly EphemeralSandboxDisplayStatusV1[] = [
  "PROVISIONING",
  "RUNNING",
  "AWAITING_APPROVAL",
  "RESUMING",
  "DESTROYING",
  "DESTROYED",
];

export const ephemeralSandboxUrls = {
  list: (dataWorkspaceId?: string) => {
    if (dataWorkspaceId !== undefined) {
      if (!uuid(dataWorkspaceId)) throw new HumanContractError();
      return `/api/v1/human/ephemeral-sandboxes?data_workspace_id=${dataWorkspaceId}`;
    }
    return "/api/v1/human/ephemeral-sandboxes";
  },
  kill: (operationId: string) => {
    if (!uuid(operationId)) throw new HumanContractError();
    return `/api/v1/human/ephemeral-sandboxes/${operationId}/kill`;
  },
};

export function parseEphemeralSandboxView(value: unknown): EphemeralSandboxViewV1 {
  if (!object(value)) throw new HumanContractError();
  if (
    typeof value.operation_id !== "string" ||
    !uuid(value.operation_id) ||
    typeof value.mission_id !== "string" ||
    !uuid(value.mission_id) ||
    typeof value.workflow !== "string" ||
    typeof value.profile !== "string" ||
    typeof value.display_status !== "string" ||
    !DISPLAY_STATUSES.has(value.display_status as EphemeralSandboxDisplayStatusV1) ||
    typeof value.raw_state !== "string" ||
    typeof value.generation !== "number" ||
    typeof value.policy_generation !== "number" ||
    !object(value.isolation) ||
    typeof value.isolation.egress_blocked !== "boolean" ||
    typeof value.isolation.egress_policy !== "string" ||
    typeof value.isolation.zero_secret_c14_relay !== "boolean" ||
    typeof value.isolation.non_root_readonly_rootfs !== "boolean" ||
    typeof value.isolation.namespace !== "string" ||
    typeof value.isolation.cluster_id !== "string" ||
    typeof value.residual_pods !== "number" ||
    typeof value.terminal !== "boolean" ||
    typeof value.cleanup_confirmed !== "boolean" ||
    typeof value.resources_absent !== "boolean" ||
    (value.display_status === "DESTROYED" &&
      (!value.cleanup_confirmed || !value.resources_absent || value.residual_pods !== 0)) ||
    typeof value.quota_held !== "boolean" ||
    typeof value.created_at !== "number" ||
    typeof value.observed_at !== "number" ||
    typeof value.expires_at !== "number" ||
    typeof value.job_name !== "string"
  ) {
    throw new HumanContractError();
  }

  let approvalCheckpoint: EphemeralSandboxApprovalCheckpointV1 | undefined;
  if (value.approval_checkpoint !== undefined && value.approval_checkpoint !== null) {
    if (!object(value.approval_checkpoint)) throw new HumanContractError();
    const cp = value.approval_checkpoint;
    if (
      typeof cp.approval_request_id !== "string" ||
      typeof cp.approval_digest !== "string" ||
      typeof cp.checkpoint_sha256 !== "string" ||
      typeof cp.checkpoint_generation !== "number" ||
      typeof cp.pod1_destruction_confirmed !== "boolean" ||
      typeof cp.suspended_at !== "number"
    ) {
      throw new HumanContractError();
    }
    approvalCheckpoint = {
      approval_request_id: cp.approval_request_id,
      approval_digest: cp.approval_digest,
      checkpoint_sha256: cp.checkpoint_sha256,
      checkpoint_generation: cp.checkpoint_generation,
      approval_expires_at: typeof cp.approval_expires_at === "number" ? cp.approval_expires_at : undefined,
      pod1_uid: typeof cp.pod1_uid === "string" ? cp.pod1_uid : undefined,
      pod1_destruction_confirmed: cp.pod1_destruction_confirmed,
      suspended_at: cp.suspended_at,
    };
  }

  return {
    operation_id: value.operation_id,
    mission_id: value.mission_id,
    workflow: value.workflow,
    profile: value.profile,
    execution_mode: typeof value.execution_mode === "string" ? value.execution_mode : undefined,
    display_status: value.display_status as EphemeralSandboxDisplayStatusV1,
    raw_state: value.raw_state,
    generation: value.generation,
    policy_generation: value.policy_generation,
    isolation: {
      egress_blocked: value.isolation.egress_blocked,
      egress_policy: value.isolation.egress_policy,
      zero_secret_c14_relay: value.isolation.zero_secret_c14_relay,
      non_root_readonly_rootfs: value.isolation.non_root_readonly_rootfs,
      runtime_class:
        typeof value.isolation.runtime_class === "string"
          ? value.isolation.runtime_class
          : undefined,
      namespace: value.isolation.namespace,
      cluster_id: value.isolation.cluster_id,
    },
    residual_pods: value.residual_pods,
    terminal: value.terminal,
    cleanup_confirmed: value.cleanup_confirmed,
    resources_absent: value.resources_absent,
    quota_held: value.quota_held,
    terminal_reason: typeof value.terminal_reason === "string" ? value.terminal_reason : undefined,
    revocation_reason: typeof value.revocation_reason === "string" ? value.revocation_reason : undefined,
    created_at: value.created_at,
    observed_at: value.observed_at,
    expires_at: value.expires_at,
    revoked_at: typeof value.revoked_at === "number" ? value.revoked_at : undefined,
    approval_checkpoint: approvalCheckpoint,
    resumed_from_operation_id:
      typeof value.resumed_from_operation_id === "string" && uuid(value.resumed_from_operation_id)
        ? value.resumed_from_operation_id
        : undefined,
    previous_pod_uid: typeof value.previous_pod_uid === "string" ? value.previous_pod_uid : undefined,
    pod_name: typeof value.pod_name === "string" ? value.pod_name : undefined,
    pod_uid: typeof value.pod_uid === "string" ? value.pod_uid : undefined,
    job_name: value.job_name,
    job_uid: typeof value.job_uid === "string" ? value.job_uid : undefined,
    data_workspace_id:
      typeof value.data_workspace_id === "string" && uuid(value.data_workspace_id)
        ? value.data_workspace_id
        : undefined,
    data_workspace_slug:
      typeof value.data_workspace_slug === "string" && value.data_workspace_slug.length <= 64
        ? value.data_workspace_slug
        : undefined,
  };
}

export function parseEphemeralSandboxList(value: unknown): EphemeralSandboxListResponseV1 {
  if (
    !object(value) ||
    value.schema_version !== "ai-guard.ephemeral-sandboxes.v1" ||
    typeof value.enabled !== "boolean" ||
    typeof value.active_count !== "number" ||
    typeof value.awaiting_approval_count !== "number" ||
    typeof value.destroyed_count !== "number" ||
    typeof value.residual_pods_total !== "number" ||
    !Array.isArray(value.items)
  ) {
    throw new HumanContractError();
  }
  return {
    schema_version: value.schema_version,
    enabled: value.enabled,
    active_count: value.active_count,
    awaiting_approval_count: value.awaiting_approval_count,
    destroyed_count: value.destroyed_count,
    residual_pods_total: value.residual_pods_total,
    items: value.items.map(parseEphemeralSandboxView),
  };
}

/** Formats an internal workflow slug into a clean human-readable title (zero raw UUID on facade). */
export function humanEphemeralWorkflowTitle(workflow: string, locale: "fr" | "en"): string {
  const slug = workflow.trim().toLowerCase();
  if (slug.includes("sirh") || slug.includes("cdr")) {
    return locale === "fr"
      ? "Workflow RH SIRH — Traitement pièces CDR"
      : "HR SIRH Workflow — CDR Files Processing";
  }
  if (slug.includes("15-steps") || slug.includes("15-etapes")) {
    return locale === "fr"
      ? "Workflow automatisé 15 étapes"
      : "15-Step Automated Workflow";
  }
  if (slug === "aifm-ephemeral-unleash") {
    return locale === "fr"
      ? "Mission éphémère isolée Unleash"
      : "Isolated Unleash Ephemeral Mission";
  }
  const cleaned = workflow
    .replace(/^[a-z0-9]+[-_]/i, (prefix) => (prefix.toLowerCase() === "aifm-" ? "" : prefix))
    .replace(/[-_]+/g, " ")
    .trim();
  if (!cleaned) {
    return locale === "fr" ? "Sandbox éphémère isolée" : "Isolated ephemeral sandbox";
  }
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}
