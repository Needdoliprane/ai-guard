import assert from "node:assert/strict";
import { test } from "node:test";
import {
  capabilitiesUrls,
  parseHumanCapabilities,
  parsePolicyExplanationResult,
  parsePolicySimulationResult,
  policyExplainBody,
  policySimulateBody,
} from "../src/capabilities-model.ts";

const RECEIPT = {
  request_id: "11111111-1111-4111-8111-111111111111",
  audit_event_id: "22222222-2222-4222-8222-222222222222",
  received_at: "2026-12-09T23:00:00Z",
};

const VALID_CAPABILITIES = {
  version: 1,
  evaluated_at: "2026-12-09T23:00:00Z",
  deployment_mode: "local_compose",
  caller_role: "admin",
  caller_capabilities: ["read_metadata", "approve_egress"],
  features: {
    guard_v1_enabled: true,
    aifm_mode2_enabled: false,
    persistent_sessions_enabled: true,
    multi_tenant_enabled: false,
    kubernetes_enabled: false,
    ai_assistant_enabled: false,
    ai_assistant_provider_label: null,
  },
  decision_engine: {
    kind: "rust_rules",
    label: "Moteur Rust déterministe",
    selection_source: "default",
  },
  catalog: {
    security_presets: [
      {
        id: "strict",
        label_fr: "Strict",
        label_en: "Strict",
        description_fr: "Refus total",
        description_en: "Deny all",
        ttl_hours: 24,
        destinations: [],
      },
      {
        id: "balanced",
        label_fr: "Équilibré",
        label_en: "Balanced",
        description_fr: "Dépôts standards",
        description_en: "Standard registries",
        ttl_hours: 24,
        destinations: [{ host: "api.github.com", port: 443, protocol: "https" }],
      },
    ],
    known_hosts: [
      {
        host: "api.github.com",
        port: 443,
        protocol: "https",
        category: "code",
        label_fr: "API GitHub",
        label_en: "GitHub API",
      },
    ],
    worker_images: [
      { image: "agentsandbox-unleash-worker:307c3350", label: "Unleash Worker", source: "default" },
    ],
    ai_providers: [
      {
        id: "claude_code_subscription",
        client: "claude_code",
        auth_mode: "subscription",
        label_fr: "Claude Code (Abonnement)",
        label_en: "Claude Code (Subscription)",
        models: ["claude-haiku-5-5"],
      },
    ],
    action_kinds: [
      {
        id: "network_connect",
        aliases: ["network_egress"],
        label_fr: "Connexion réseau",
        label_en: "Network connection",
        target_kind: "host_port",
        example_target: "api.github.com:443",
      },
    ],
    tenants: [{ id: "ai-guard-demo", label: "OVPT Démo" }],
    roles: [{ id: "admin", label_fr: "Administrateur", label_en: "Administrator" }],
  },
  read_receipt: RECEIPT,
};

test("parseHumanCapabilities valide le contrat fermé et rejette tout champ ou mode inconnu", () => {
  const parsed = parseHumanCapabilities(VALID_CAPABILITIES);
  assert.equal(parsed.deployment_mode, "local_compose");
  assert.equal(parsed.caller_role, "admin");
  assert.equal(parsed.features.kubernetes_enabled, false);
  assert.equal(parsed.catalog.security_presets.length, 2);
  assert.equal(capabilitiesUrls.get(), "/api/v1/human/capabilities");

  assert.throws(() => parseHumanCapabilities({ ...VALID_CAPABILITIES, extra: 1 }));
  assert.throws(() => parseHumanCapabilities({ ...VALID_CAPABILITIES, deployment_mode: "cloud_magic" }));
  assert.throws(() => parseHumanCapabilities({ ...VALID_CAPABILITIES, caller_role: "root" }));
});

test("policySimulateBody et parsePolicySimulationResult couvrent action et egress_policy_preview", () => {
  const actionJson = JSON.parse(
    policySimulateBody({
      kind: "action",
      action_kind: "network_connect",
      target: "api.github.com:443",
      isolation_mode: "strict",
    }),
  );
  assert.equal(actionJson.version, 1);
  assert.equal(actionJson.kind, "action");
  assert.equal(actionJson.target, "api.github.com:443");

  const previewJson = JSON.parse(
    policySimulateBody({
      kind: "egress_policy_preview",
      selector: "tenant",
      ttl_hours: 24,
      destinations: [{ host: "169.254.169.254", port: 80, protocol: "http" }],
    }),
  );
  assert.equal(previewJson.kind, "egress_policy_preview");
  assert.equal(previewJson.destinations[0].host, "169.254.169.254");

  const simRes = parsePolicySimulationResult({
    version: 1,
    kind: "egress_policy_preview",
    dry_run: true,
    valid: false,
    evaluated_at: "2026-12-09T23:00:00Z",
    verdict: "deny",
    reason_code: "ssrf_blocked",
    summary_fr: "Adresse métadonnées cloud bloquée.",
    summary_en: "Cloud metadata address blocked.",
    checks: [
      {
        layer: "ssrf",
        outcome: "deny",
        code: "private_ip_blocked",
        message_fr: "Adresse interne interdite",
        message_en: "Private IP forbidden",
      },
    ],
    conflicts: [
      {
        code: "ssrf_metadata",
        severity: "error",
        field: "destinations[0].host",
        message_fr: "169.254.169.254 est interdit",
        message_en: "169.254.169.254 is forbidden",
        suggested_fix: "Retirez cette destination.",
      },
    ],
    normalized_destinations: [],
    read_receipt: RECEIPT,
  });
  assert.equal(simRes.valid, false);
  assert.equal(simRes.dry_run, true);
  assert.equal(simRes.conflicts.length, 1);

  assert.throws(() => parsePolicySimulationResult({ ...simRes, dry_run: false }));
});

test("parsePolicyExplanationResult impose auto_applied=false (zéro auto-application silencieuse)", () => {
  const body = JSON.parse(
    policyExplainBody({
      locale: "fr",
      mode: "egress_policy",
      error_code: "ssrf_metadata",
      destinations: [{ host: "169.254.169.254", port: 80, protocol: "http" }],
    }),
  );
  assert.equal(body.version, 1);
  assert.equal(body.mode, "egress_policy");

  const valid = {
    version: 1,
    evaluated_at: "2026-12-09T23:00:00Z",
    source: "deterministic_analyzer",
    provider_label: null,
    auto_applied: false,
    explanation_fr: "L’adresse 169.254.169.254 pointe vers les métadonnées cloud internes.",
    explanation_en: "169.254.169.254 targets internal cloud metadata.",
    root_causes: [{ code: "ssrf", message_fr: "IP lien-local", message_en: "Link-local IP" }],
    proposed_destinations: [{ host: "api.github.com", port: 443, protocol: "https" }],
    proposed_patch: {
      remove_hosts: ["169.254.169.254"],
      add_destinations: [{ host: "api.github.com", port: 443, protocol: "https" }],
      recommended_ttl_hours: 24,
      summary_fr: "Retirer l’adresse interne et conserver api.github.com:443.",
      summary_en: "Remove internal address and keep api.github.com:443.",
    },
    server_validation: { valid: true, errors: [], warnings: [] },
    read_receipt: RECEIPT,
  };
  const parsed = parsePolicyExplanationResult(valid);
  assert.equal(parsed.auto_applied, false);
  assert.equal(parsed.source, "deterministic_analyzer");
  assert.equal(parsed.server_validation.valid, true);

  // Must fail closed if backend ever returned auto_applied: true
  assert.throws(() => parsePolicyExplanationResult({ ...valid, auto_applied: true }));
  assert.throws(() => parsePolicyExplanationResult({ ...valid, unknown: true }));
});
