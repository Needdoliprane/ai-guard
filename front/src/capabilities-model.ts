// Pure fail-closed wire models for adaptive deployment capabilities, dry-run policy simulation,
// and opt-in safe AI policy explanation/proposals. Zero DOM, zero network, zero clock.
import { HumanContractError, boundedText, object, uuid, type ReadReceipt } from "./human-model.ts";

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

const nonNilUuid = (value: unknown): value is string =>
  uuid(value) && value !== "00000000-0000-0000-0000-000000000000";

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
// 1. Capabilities & Dynamic Catalog: GET /api/v1/human/capabilities
// ---------------------------------------------------------------------------

export type DeploymentMode = "local_compose" | "enterprise" | "kubernetes";
export type CatalogProtocol = "https" | "http" | "tcp";

export interface CatalogDestinationV1 {
  host: string;
  port: number;
  protocol: CatalogProtocol;
}

export interface SecurityPresetV1 {
  id: string;
  label_fr: string;
  label_en: string;
  description_fr: string;
  description_en: string;
  ttl_hours: number;
  destinations: CatalogDestinationV1[];
}

export interface KnownHostV1 {
  host: string;
  port: number;
  protocol: CatalogProtocol;
  category: string;
  label_fr: string;
  label_en: string;
}

export interface WorkerImageOptionV1 {
  image: string;
  label: string;
  source: "configured" | "default";
}

export interface AiProviderOptionV1 {
  id: string;
  client: string;
  auth_mode: string;
  label_fr: string;
  label_en: string;
  models: string[];
}

export interface ActionKindOptionV1 {
  id: string;
  aliases: string[];
  label_fr: string;
  label_en: string;
  target_kind: string;
  example_target: string;
}

export interface TenantCatalogOptionV1 {
  id: string;
  label: string;
}

export interface RoleCatalogOptionV1 {
  id: string;
  label_fr: string;
  label_en: string;
}

export interface RuntimeFeaturesV1 {
  guard_v1_enabled: boolean;
  aifm_mode2_enabled: boolean;
  persistent_sessions_enabled: boolean;
  multi_tenant_enabled: boolean;
  kubernetes_enabled: boolean;
  ai_assistant_enabled: boolean;
  ai_assistant_provider_label: string | null;
}

export interface DecisionEngineInfoV1 {
  kind: string;
  label: string;
  selection_source: string;
}

export interface HumanCapabilitiesCatalogV1 {
  security_presets: SecurityPresetV1[];
  known_hosts: KnownHostV1[];
  worker_images: WorkerImageOptionV1[];
  ai_providers: AiProviderOptionV1[];
  action_kinds: ActionKindOptionV1[];
  tenants: TenantCatalogOptionV1[];
  roles: RoleCatalogOptionV1[];
}

export interface HumanCapabilitiesV1 {
  version: 1;
  evaluated_at: string;
  deployment_mode: DeploymentMode;
  caller_role: "admin" | "user";
  caller_capabilities: string[];
  features: RuntimeFeaturesV1;
  decision_engine: DecisionEngineInfoV1;
  catalog: HumanCapabilitiesCatalogV1;
  read_receipt: ReadReceipt;
}

function parseDestination(value: unknown): CatalogDestinationV1 {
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
    protocol: value.protocol as CatalogProtocol,
  };
}

export const capabilitiesUrls = {
  get: () => "/api/v1/human/capabilities",
  simulate: () => "/api/v1/human/policy/simulate",
  explain: () => "/api/v1/human/policy/explain",
};

export function parseHumanCapabilities(value: unknown): HumanCapabilitiesV1 {
  closed(value, [
    "version",
    "evaluated_at",
    "deployment_mode",
    "caller_role",
    "caller_capabilities",
    "features",
    "decision_engine",
    "catalog",
    "read_receipt",
  ]);
  requireContract(
    value.version === 1 &&
      instant(value.evaluated_at) &&
      (value.deployment_mode === "local_compose" ||
        value.deployment_mode === "enterprise" ||
        value.deployment_mode === "kubernetes") &&
      (value.caller_role === "admin" || value.caller_role === "user") &&
      Array.isArray(value.caller_capabilities) &&
      value.caller_capabilities.length <= 64 &&
      value.caller_capabilities.every((c) => boundedText(c, 64)),
  );

  closed(value.features, [
    "guard_v1_enabled",
    "aifm_mode2_enabled",
    "persistent_sessions_enabled",
    "multi_tenant_enabled",
    "kubernetes_enabled",
    "ai_assistant_enabled",
    "ai_assistant_provider_label",
  ]);
  requireContract(
    typeof value.features.guard_v1_enabled === "boolean" &&
      typeof value.features.aifm_mode2_enabled === "boolean" &&
      typeof value.features.persistent_sessions_enabled === "boolean" &&
      typeof value.features.multi_tenant_enabled === "boolean" &&
      typeof value.features.kubernetes_enabled === "boolean" &&
      typeof value.features.ai_assistant_enabled === "boolean" &&
      (value.features.ai_assistant_provider_label === null ||
        boundedText(value.features.ai_assistant_provider_label, 128)),
  );

  closed(value.decision_engine, ["kind", "label", "selection_source"]);
  requireContract(
    boundedText(value.decision_engine.kind, 64) &&
      boundedText(value.decision_engine.label, 160) &&
      boundedText(value.decision_engine.selection_source, 64),
  );

  closed(value.catalog, [
    "security_presets",
    "known_hosts",
    "worker_images",
    "ai_providers",
    "action_kinds",
    "tenants",
    "roles",
  ]);

  requireContract(Array.isArray(value.catalog.security_presets) && value.catalog.security_presets.length <= 32);
  const security_presets = value.catalog.security_presets.map((p): SecurityPresetV1 => {
    closed(p, ["id", "label_fr", "label_en", "description_fr", "description_en", "ttl_hours", "destinations"]);
    requireContract(
      boundedText(p.id, 64) &&
        boundedText(p.label_fr, 160) &&
        boundedText(p.label_en, 160) &&
        boundedText(p.description_fr, 512) &&
        boundedText(p.description_en, 512) &&
        nonNegInt(p.ttl_hours) &&
        Array.isArray(p.destinations) &&
        p.destinations.length <= 64,
    );
    return {
      id: p.id as string,
      label_fr: p.label_fr as string,
      label_en: p.label_en as string,
      description_fr: p.description_fr as string,
      description_en: p.description_en as string,
      ttl_hours: p.ttl_hours as number,
      destinations: p.destinations.map(parseDestination),
    };
  });

  requireContract(Array.isArray(value.catalog.known_hosts) && value.catalog.known_hosts.length <= 128);
  const known_hosts = value.catalog.known_hosts.map((h): KnownHostV1 => {
    closed(h, ["host", "port", "protocol", "category", "label_fr", "label_en"]);
    requireContract(
      boundedText(h.host, 253) &&
        nonNegInt(h.port) &&
        h.port >= 1 &&
        h.port <= 65535 &&
        (h.protocol === "https" || h.protocol === "http" || h.protocol === "tcp") &&
        boundedText(h.category, 64) &&
        boundedText(h.label_fr, 160) &&
        boundedText(h.label_en, 160),
    );
    return {
      host: h.host as string,
      port: h.port as number,
      protocol: h.protocol as CatalogProtocol,
      category: h.category as string,
      label_fr: h.label_fr as string,
      label_en: h.label_en as string,
    };
  });

  requireContract(Array.isArray(value.catalog.worker_images) && value.catalog.worker_images.length <= 64);
  const worker_images = value.catalog.worker_images.map((w): WorkerImageOptionV1 => {
    closed(w, ["image", "label", "source"]);
    requireContract(
      boundedText(w.image, 256) &&
        boundedText(w.label, 160) &&
        (w.source === "configured" || w.source === "default"),
    );
    return {
      image: w.image as string,
      label: w.label as string,
      source: w.source as "configured" | "default",
    };
  });

  requireContract(Array.isArray(value.catalog.ai_providers) && value.catalog.ai_providers.length <= 64);
  const ai_providers = value.catalog.ai_providers.map((a): AiProviderOptionV1 => {
    closed(a, ["id", "client", "auth_mode", "label_fr", "label_en", "models"]);
    requireContract(
      boundedText(a.id, 64) &&
        boundedText(a.client, 64) &&
        boundedText(a.auth_mode, 64) &&
        boundedText(a.label_fr, 160) &&
        boundedText(a.label_en, 160) &&
        Array.isArray(a.models) &&
        a.models.length <= 64 &&
        a.models.every((m) => boundedText(m, 128)),
    );
    return {
      id: a.id as string,
      client: a.client as string,
      auth_mode: a.auth_mode as string,
      label_fr: a.label_fr as string,
      label_en: a.label_en as string,
      models: a.models as string[],
    };
  });

  requireContract(Array.isArray(value.catalog.action_kinds) && value.catalog.action_kinds.length <= 64);
  const action_kinds = value.catalog.action_kinds.map((k): ActionKindOptionV1 => {
    closed(k, ["id", "aliases", "label_fr", "label_en", "target_kind", "example_target"]);
    requireContract(
      boundedText(k.id, 64) &&
        Array.isArray(k.aliases) &&
        k.aliases.length <= 16 &&
        k.aliases.every((al) => boundedText(al, 64)) &&
        boundedText(k.label_fr, 160) &&
        boundedText(k.label_en, 160) &&
        boundedText(k.target_kind, 64) &&
        boundedText(k.example_target, 256),
    );
    return {
      id: k.id as string,
      aliases: k.aliases as string[],
      label_fr: k.label_fr as string,
      label_en: k.label_en as string,
      target_kind: k.target_kind as string,
      example_target: k.example_target as string,
    };
  });

  requireContract(Array.isArray(value.catalog.tenants) && value.catalog.tenants.length <= 32);
  const tenants = value.catalog.tenants.map((t): TenantCatalogOptionV1 => {
    closed(t, ["id", "label"]);
    requireContract(boundedText(t.id, 128) && boundedText(t.label, 160));
    return { id: t.id as string, label: t.label as string };
  });

  requireContract(Array.isArray(value.catalog.roles) && value.catalog.roles.length <= 16);
  const roles = value.catalog.roles.map((r): RoleCatalogOptionV1 => {
    closed(r, ["id", "label_fr", "label_en"]);
    requireContract(boundedText(r.id, 64) && boundedText(r.label_fr, 160) && boundedText(r.label_en, 160));
    return {
      id: r.id as string,
      label_fr: r.label_fr as string,
      label_en: r.label_en as string,
    };
  });

  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    deployment_mode: value.deployment_mode as DeploymentMode,
    caller_role: value.caller_role as "admin" | "user",
    caller_capabilities: value.caller_capabilities as string[],
    features: {
      guard_v1_enabled: value.features.guard_v1_enabled as boolean,
      aifm_mode2_enabled: value.features.aifm_mode2_enabled as boolean,
      persistent_sessions_enabled: value.features.persistent_sessions_enabled as boolean,
      multi_tenant_enabled: value.features.multi_tenant_enabled as boolean,
      kubernetes_enabled: value.features.kubernetes_enabled as boolean,
      ai_assistant_enabled: value.features.ai_assistant_enabled as boolean,
      ai_assistant_provider_label: value.features.ai_assistant_provider_label as string | null,
    },
    decision_engine: {
      kind: value.decision_engine.kind as string,
      label: value.decision_engine.label as string,
      selection_source: value.decision_engine.selection_source as string,
    },
    catalog: {
      security_presets,
      known_hosts,
      worker_images,
      ai_providers,
      action_kinds,
      tenants,
      roles,
    },
    read_receipt: parseReceipt(value.read_receipt),
  };
}

// ---------------------------------------------------------------------------
// 2. Dry-Run Policy & Action Simulator: POST /api/v1/human/policy/simulate
// ---------------------------------------------------------------------------

export interface PolicySimulateActionRequestV1 {
  kind: "action";
  action_kind: string;
  target: string;
  verb?: string;
  isolation_mode?: "strict" | "standard";
  session_id?: string | null;
  subject_key?: string | null;
}

export interface PolicySimulateEgressPreviewRequestV1 {
  kind: "egress_policy_preview";
  selector: "tenant" | "session";
  session_id?: string | null;
  ttl_hours?: number;
  not_before_ms?: number | null;
  expires_at_ms?: number | null;
  destinations: CatalogDestinationV1[];
}

export type PolicySimulateRequestV1 = PolicySimulateActionRequestV1 | PolicySimulateEgressPreviewRequestV1;

export interface PolicySimulationCheckV1 {
  layer: string;
  outcome: "pass" | "deny" | "require_approval" | "warn" | "not_applicable";
  code: string;
  message_fr: string;
  message_en: string;
}

export interface PolicyConflictV1 {
  code: string;
  severity: "error" | "warning";
  field: string;
  message_fr: string;
  message_en: string;
  suggested_fix: string | null;
}

export interface PolicySimulationResultV1 {
  version: 1;
  kind: "action" | "egress_policy_preview";
  dry_run: true;
  valid: boolean;
  evaluated_at: string;
  verdict: "allow" | "deny" | "require_approval";
  reason_code: string;
  summary_fr: string;
  summary_en: string;
  checks: PolicySimulationCheckV1[];
  conflicts: PolicyConflictV1[];
  normalized_destinations: CatalogDestinationV1[];
  read_receipt: ReadReceipt;
}

function parseConflict(value: unknown): PolicyConflictV1 {
  closed(value, ["code", "severity", "field", "message_fr", "message_en"], ["suggested_fix"]);
  requireContract(
    boundedText(value.code, 128) &&
      (value.severity === "error" || value.severity === "warning") &&
      typeof value.field === "string" &&
      value.field.length <= 128 &&
      boundedText(value.message_fr, 1024) &&
      boundedText(value.message_en, 1024) &&
      (value.suggested_fix === undefined ||
        value.suggested_fix === null ||
        boundedText(value.suggested_fix, 512)),
  );
  return {
    code: value.code as string,
    severity: value.severity as "error" | "warning",
    field: value.field as string,
    message_fr: value.message_fr as string,
    message_en: value.message_en as string,
    suggested_fix: (value.suggested_fix as string | null | undefined) ?? null,
  };
}

export function policySimulateBody(req: PolicySimulateRequestV1): string {
  if (req.kind === "action") {
    const actionKind = req.action_kind.trim();
    const target = req.target.trim();
    requireContract(boundedText(actionKind, 64) && boundedText(target, 512));
    if (req.session_id) requireContract(nonNilUuid(req.session_id));
    if (req.verb !== undefined) requireContract(boundedText(req.verb.trim(), 64));
    if (req.isolation_mode !== undefined) {
      requireContract(req.isolation_mode === "strict" || req.isolation_mode === "standard");
    }
    if (req.subject_key) requireContract(boundedText(req.subject_key.trim(), 256));
    return JSON.stringify({
      version: 1,
      kind: "action",
      action_kind: actionKind,
      target,
      ...(req.verb?.trim() ? { verb: req.verb.trim() } : {}),
      ...(req.isolation_mode ? { isolation_mode: req.isolation_mode } : {}),
      ...(req.session_id ? { session_id: req.session_id } : { session_id: null }),
      ...(req.subject_key?.trim() ? { subject_key: req.subject_key.trim() } : { subject_key: null }),
    });
  }
  requireContract(
    (req.selector === "tenant" || req.selector === "session") &&
      Array.isArray(req.destinations) &&
      req.destinations.length <= 128,
  );
  if (req.selector === "session" && req.session_id) {
    requireContract(nonNilUuid(req.session_id));
  }
  const destinations = req.destinations.map((d) => ({
    host: d.host.trim(),
    port: d.port,
    protocol: d.protocol,
  }));
  return JSON.stringify({
    version: 1,
    kind: "egress_policy_preview",
    selector: req.selector,
    session_id: req.session_id ?? null,
    ...(req.ttl_hours !== undefined ? { ttl_hours: req.ttl_hours } : {}),
    ...(req.not_before_ms !== undefined ? { not_before_ms: req.not_before_ms } : {}),
    ...(req.expires_at_ms !== undefined ? { expires_at_ms: req.expires_at_ms } : {}),
    destinations,
  });
}

export function parsePolicySimulationResult(value: unknown): PolicySimulationResultV1 {
  closed(value, [
    "version",
    "kind",
    "dry_run",
    "valid",
    "evaluated_at",
    "verdict",
    "reason_code",
    "summary_fr",
    "summary_en",
    "checks",
    "conflicts",
    "normalized_destinations",
    "read_receipt",
  ]);
  requireContract(
    value.version === 1 &&
      (value.kind === "action" || value.kind === "egress_policy_preview") &&
      value.dry_run === true &&
      typeof value.valid === "boolean" &&
      instant(value.evaluated_at) &&
      (value.verdict === "allow" || value.verdict === "deny" || value.verdict === "require_approval") &&
      boundedText(value.reason_code, 128) &&
      boundedText(value.summary_fr, 1024) &&
      boundedText(value.summary_en, 1024) &&
      Array.isArray(value.checks) &&
      value.checks.length <= 32 &&
      Array.isArray(value.conflicts) &&
      value.conflicts.length <= 128 &&
      Array.isArray(value.normalized_destinations) &&
      value.normalized_destinations.length <= 128,
  );
  const checks = value.checks.map((c): PolicySimulationCheckV1 => {
    closed(c, ["layer", "outcome", "code", "message_fr", "message_en"]);
    requireContract(
      boundedText(c.layer, 64) &&
        ["pass", "deny", "require_approval", "warn", "not_applicable"].includes(String(c.outcome)) &&
        boundedText(c.code, 128) &&
        boundedText(c.message_fr, 1024) &&
        boundedText(c.message_en, 1024),
    );
    return {
      layer: c.layer as string,
      outcome: c.outcome as PolicySimulationCheckV1["outcome"],
      code: c.code as string,
      message_fr: c.message_fr as string,
      message_en: c.message_en as string,
    };
  });
  return {
    version: 1,
    kind: value.kind as "action" | "egress_policy_preview",
    dry_run: true,
    valid: value.valid as boolean,
    evaluated_at: value.evaluated_at as string,
    verdict: value.verdict as "allow" | "deny" | "require_approval",
    reason_code: value.reason_code as string,
    summary_fr: value.summary_fr as string,
    summary_en: value.summary_en as string,
    checks,
    conflicts: value.conflicts.map(parseConflict),
    normalized_destinations: value.normalized_destinations.map(parseDestination),
    read_receipt: parseReceipt(value.read_receipt),
  };
}

// ---------------------------------------------------------------------------
// 3. Opt-In Safe AI Policy Explanation & Fix Proposal: POST /api/v1/human/policy/explain
// ---------------------------------------------------------------------------

export interface PolicyExplainRequestV1 {
  locale?: "fr" | "en";
  mode: "egress_policy" | "action_denial" | "general_error";
  error_code?: string;
  error_message?: string;
  action_kind?: string;
  target?: string;
  selector?: "tenant" | "session";
  session_id?: string | null;
  destinations?: CatalogDestinationV1[];
  ttl_hours?: number;
}

export interface PolicyRootCauseV1 {
  code: string;
  message_fr: string;
  message_en: string;
}

export interface PolicyProposedPatchV1 {
  remove_hosts: string[];
  add_destinations: CatalogDestinationV1[];
  recommended_ttl_hours: number | null;
  summary_fr: string;
  summary_en: string;
}

export interface PolicyExplanationResultV1 {
  version: 1;
  evaluated_at: string;
  source: "ai_assistant" | "deterministic_analyzer";
  provider_label: string | null;
  auto_applied: false;
  explanation_fr: string;
  explanation_en: string;
  root_causes: PolicyRootCauseV1[];
  proposed_destinations: CatalogDestinationV1[];
  proposed_patch: PolicyProposedPatchV1 | null;
  server_validation: {
    valid: boolean;
    errors: PolicyConflictV1[];
    warnings: PolicyConflictV1[];
  };
  read_receipt: ReadReceipt;
}

export function policyExplainBody(req: PolicyExplainRequestV1): string {
  requireContract(
    req.mode === "egress_policy" || req.mode === "action_denial" || req.mode === "general_error",
  );
  if (req.locale !== undefined) requireContract(req.locale === "fr" || req.locale === "en");
  if (req.session_id) requireContract(nonNilUuid(req.session_id));
  if (req.error_message !== undefined) requireContract(req.error_message.length <= 1024);
  return JSON.stringify({
    version: 1,
    ...(req.locale ? { locale: req.locale } : {}),
    mode: req.mode,
    ...(req.error_code ? { error_code: req.error_code } : {}),
    ...(req.error_message ? { error_message: req.error_message } : {}),
    ...(req.action_kind ? { action_kind: req.action_kind } : {}),
    ...(req.target ? { target: req.target } : {}),
    ...(req.selector ? { selector: req.selector } : {}),
    ...(req.session_id !== undefined ? { session_id: req.session_id } : {}),
    ...(req.destinations ? { destinations: req.destinations } : {}),
    ...(req.ttl_hours !== undefined ? { ttl_hours: req.ttl_hours } : {}),
  });
}

export function parsePolicyExplanationResult(value: unknown): PolicyExplanationResultV1 {
  closed(value, [
    "version",
    "evaluated_at",
    "source",
    "provider_label",
    "auto_applied",
    "explanation_fr",
    "explanation_en",
    "root_causes",
    "proposed_destinations",
    "proposed_patch",
    "server_validation",
    "read_receipt",
  ]);
  // Fail-closed invariant: auto_applied MUST ALWAYS be false (zero silent auto-apply).
  requireContract(
    value.version === 1 &&
      instant(value.evaluated_at) &&
      (value.source === "ai_assistant" || value.source === "deterministic_analyzer") &&
      (value.provider_label === null || boundedText(value.provider_label, 128)) &&
      value.auto_applied === false &&
      boundedText(value.explanation_fr, 2048) &&
      boundedText(value.explanation_en, 2048) &&
      Array.isArray(value.root_causes) &&
      value.root_causes.length <= 32 &&
      Array.isArray(value.proposed_destinations) &&
      value.proposed_destinations.length <= 128,
  );

  const root_causes = value.root_causes.map((rc): PolicyRootCauseV1 => {
    closed(rc, ["code", "message_fr", "message_en"]);
    requireContract(
      boundedText(rc.code, 128) && boundedText(rc.message_fr, 1024) && boundedText(rc.message_en, 1024),
    );
    return {
      code: rc.code as string,
      message_fr: rc.message_fr as string,
      message_en: rc.message_en as string,
    };
  });

  let proposed_patch: PolicyProposedPatchV1 | null = null;
  if (value.proposed_patch !== null) {
    closed(value.proposed_patch, [
      "remove_hosts",
      "add_destinations",
      "recommended_ttl_hours",
      "summary_fr",
      "summary_en",
    ]);
    requireContract(
      Array.isArray(value.proposed_patch.remove_hosts) &&
        value.proposed_patch.remove_hosts.length <= 128 &&
        value.proposed_patch.remove_hosts.every((h) => boundedText(h, 256)) &&
        Array.isArray(value.proposed_patch.add_destinations) &&
        value.proposed_patch.add_destinations.length <= 128 &&
        (value.proposed_patch.recommended_ttl_hours === null ||
          nonNegInt(value.proposed_patch.recommended_ttl_hours)) &&
        boundedText(value.proposed_patch.summary_fr, 1024) &&
        boundedText(value.proposed_patch.summary_en, 1024),
    );
    proposed_patch = {
      remove_hosts: value.proposed_patch.remove_hosts as string[],
      add_destinations: value.proposed_patch.add_destinations.map(parseDestination),
      recommended_ttl_hours: value.proposed_patch.recommended_ttl_hours as number | null,
      summary_fr: value.proposed_patch.summary_fr as string,
      summary_en: value.proposed_patch.summary_en as string,
    };
  }

  closed(value.server_validation, ["valid", "errors", "warnings"]);
  requireContract(
    typeof value.server_validation.valid === "boolean" &&
      Array.isArray(value.server_validation.errors) &&
      value.server_validation.errors.length <= 128 &&
      Array.isArray(value.server_validation.warnings) &&
      value.server_validation.warnings.length <= 128,
  );

  return {
    version: 1,
    evaluated_at: value.evaluated_at as string,
    source: value.source as "ai_assistant" | "deterministic_analyzer",
    provider_label: value.provider_label as string | null,
    auto_applied: false,
    explanation_fr: value.explanation_fr as string,
    explanation_en: value.explanation_en as string,
    root_causes,
    proposed_destinations: value.proposed_destinations.map(parseDestination),
    proposed_patch,
    server_validation: {
      valid: value.server_validation.valid as boolean,
      errors: value.server_validation.errors.map(parseConflict),
      warnings: value.server_validation.warnings.map(parseConflict),
    },
    read_receipt: parseReceipt(value.read_receipt),
  };
}
