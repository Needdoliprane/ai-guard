import assert from "node:assert/strict";
import { test } from "node:test";
import {
  formatDurationSeconds,
  formatRelativeTime,
  humanBrokerLabel,
  humanConfigKey,
  humanConfigValue,
  humanEventKind,
  humanPrincipalAuthBadge,
  humanPrincipalName,
  humanResourceLabel,
  humanRuntimeLabel,
  humanTenantName,
  humanWorkerLabel,
  isOpaqueMachineId,
} from "../src/human-display.ts";

const rawUuid = "d96c1f45-1bfe-4f50-afaa-9803426c8365";
const rawSha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

test("isOpaqueMachineId détecte UUID, empreintes hexadécimales et préfixes techniques sans faux positifs sur les noms humains", () => {
  assert.equal(isOpaqueMachineId(rawUuid), true);
  assert.equal(isOpaqueMachineId(rawSha), true);
  assert.equal(isOpaqueMachineId("wrk_1234567890abcdef"), true);
  assert.equal(isOpaqueMachineId("Alice Martin"), false);
  assert.equal(isOpaqueMachineId("Équipe Sécurité"), false);
  assert.equal(isOpaqueMachineId("tenant-demo"), false);
});

test("humanTenantName et humanPrincipalName n’exposent jamais un UUID brut en surface", () => {
  assert.equal(
    humanTenantName({ tenant_id: rawUuid, tenant_display_name: "OVPT Démo", organization_scope: "ovpt" }, "fr"),
    "OVPT Démo",
  );
  assert.equal(
    humanTenantName({ tenant_id: rawUuid, organization_scope: "ovpt" }, "fr"),
    "ovpt",
  );
  assert.equal(
    humanTenantName({ tenant_id: rawUuid, organization_scope: rawUuid }, "fr"),
    "Espace client",
  );
  assert.equal(
    humanTenantName({ tenant_id: rawUuid, organization_scope: rawUuid }, "en"),
    "Tenant workspace",
  );

  const oidcPrincipal = { kind: "human_oidc", issuer: "https://sso.example/realms/demo", subject: rawUuid };
  assert.equal(humanPrincipalName(oidcPrincipal, { displayName: "Alice Martin", locale: "fr" }), "Alice Martin");
  assert.equal(humanPrincipalName(oidcPrincipal, { displayName: null, locale: "fr" }), "Utilisateur SSO");
  assert.equal(humanPrincipalName(oidcPrincipal, { displayName: null, locale: "en" }), "SSO User");
  assert.equal(humanPrincipalName(oidcPrincipal, { displayName: null, isSelf: true, locale: "fr" }), "Vous");
  assert.equal(humanPrincipalAuthBadge(oidcPrincipal, "fr"), "SSO OIDC");
});

test("humanResourceLabel, humanWorkerLabel et humanBrokerLabel masquent les UUID et produisent des libellés lisibles", () => {
  const named = humanResourceLabel(
    { resource: { kind: "session", resource_id: rawUuid }, display_name: "Revue PR Sécurité" },
    0,
    "fr",
  );
  assert.equal(named, "Revue PR Sécurité");

  const unnamed = humanResourceLabel({ resource: { kind: "session", resource_id: rawUuid } }, 0, "fr");
  assert.doesNotMatch(unnamed, /[0-9a-f]{8}-[0-9a-f]{4}/i);
  assert.equal(unnamed, "Session #1");

  const worker = humanWorkerLabel({ runtime_kind: "docker" }, 0, "fr");
  assert.doesNotMatch(worker, /[0-9a-f]{8}-[0-9a-f]{4}/i);
  assert.equal(worker, "Worker Docker #1");

  const broker = humanBrokerLabel({ authorities: [{ runtime_kind: "docker" }], display_name: "mac-studio-01" }, 0, "fr");
  assert.equal(broker, "mac-studio-01");
  const brokerOpaque = humanBrokerLabel({ authorities: [{ runtime_kind: "kubernetes" }] }, 1, "fr");
  assert.doesNotMatch(brokerOpaque, /[0-9a-f]{8}-[0-9a-f]{4}/i);
  assert.equal(brokerOpaque, "Broker #2 · Kubernetes");

  assert.equal(humanRuntimeLabel("kubernetes"), "Kubernetes");
  assert.equal(humanRuntimeLabel("podman"), "Podman");
});

test("humanEventKind, humanConfigKey, formatRelativeTime et formatDurationSeconds traduisent proprement en FR et EN", () => {
  assert.equal(humanEventKind("control.guard_v1.evaluate", "fr"), "Évaluation GuardPort");
  assert.equal(humanEventKind("control.guard_v1.evaluate", "en"), "GuardPort evaluation");
  assert.equal(humanConfigKey("identity", "oidc", "fr"), "Authentification SSO (OIDC)");
  assert.equal(humanConfigKey("storage", "backend", "en"), "Storage engine");
  assert.equal(humanConfigValue("enabled", "fr"), "Activé");
  assert.equal(humanConfigValue("enabled", "en"), "Enabled");

  const base = Date.parse("2026-12-09T15:30:00Z");
  const twoMinAgo = formatRelativeTime("2026-12-09T15:28:00Z", "fr", base);
  assert.match(twoMinAgo.relative, /2\s+min/);
  const twoMinAgoEn = formatRelativeTime("2026-12-09T15:28:00Z", "en", base);
  assert.match(twoMinAgoEn.relative, /2\s*min/i);

  assert.equal(formatDurationSeconds(125, "fr"), "2 min 5 s");
  assert.equal(formatDurationSeconds(3660, "en"), "1h 1m");
});
