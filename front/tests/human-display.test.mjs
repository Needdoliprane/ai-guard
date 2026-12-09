import assert from "node:assert/strict";
import { test } from "node:test";
import {
  formatCount,
  formatDurationSeconds,
  formatGibSeconds,
  formatGibibytes,
  formatGroupedInteger,
  formatPerSecond,
  formatRelativeTime,
  formatRevision,
  humanApprovalActionLabel,
  humanApprovalStatus,
  humanAttentionKind,
  humanBrokerLabel,
  humanBrokerState,
  humanCapabilityLabel,
  humanConfigKey,
  humanConfigValue,
  humanContentProblem,
  humanConversationStatus,
  humanDeliveryStep,
  humanEgressOwnerLabel,
  humanEgressStatus,
  humanEventKind,
  humanEventSource,
  humanGuardScopeLabel,
  humanPrincipalAuthBadge,
  humanPrincipalName,
  humanProviderLogoutStatus,
  humanResourceKind,
  humanResourceLabel,
  humanRuntimeLabel,
  humanTenantName,
  humanWorkerLabel,
  humanWorkerNetwork,
  humanWorkerState,
  isOpaqueMachineId,
  isPlural,
  pluralize,
} from "../src/human-display.ts";
import { identityRows, identitySummary } from "../src/build-identity.ts";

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
  assert.equal(humanEventKind("control.guard_v1.evaluate", "fr"), "Évaluation de sécurité");
  assert.equal(humanEventKind("control.guard_v1.evaluate", "en"), "Security evaluation");
  assert.equal(humanEventKind("control.guard_v1.revocation", "fr"), "Arrêt d’urgence / Révocation");
  assert.equal(humanEventKind("control.guard_v1.revocation", "en"), "Emergency stop / Revocation");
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

test("humanGuardScopeLabel et humanApprovalActionLabel humanisent les chaînes techniques GuardPort sans exposer de UUID", () => {
  const scope = "project:v1cert-demo|scope_rev:1|policy_rev:12";
  assert.equal(humanGuardScopeLabel(scope, "fr"), "Projet v1cert-demo");
  assert.equal(humanGuardScopeLabel(scope, "en"), "Project v1cert-demo");

  assert.equal(humanGuardScopeLabel("global|scope_rev:0|policy_rev:2", "fr"), "Périmètre global");
  assert.equal(humanGuardScopeLabel("global|scope_rev:0|policy_rev:2", "en"), "Global scope");

  assert.equal(humanGuardScopeLabel(`project:${rawUuid}|scope_rev:1|policy_rev:3`, "fr"), "Projet");
  assert.equal(humanGuardScopeLabel(`project:${rawUuid}|scope_rev:1|policy_rev:3`, "en"), "Project");
  assert.equal(humanGuardScopeLabel("Tenant scope", "fr"), "Périmètre organisation");
  assert.equal(humanGuardScopeLabel("Tenant scope", "en"), "Organization scope");
  assert.equal(humanGuardScopeLabel("System", "fr"), "Système");
  assert.equal(humanGuardScopeLabel("System", "en"), "System");
  assert.equal(humanGuardScopeLabel("user:alice", "fr"), "alice");
  assert.equal(humanGuardScopeLabel(rawUuid, "fr"), "Périmètre contrôlé");
  assert.equal(humanGuardScopeLabel(rawSha, "en"), "Controlled scope");
  assert.equal(humanGuardScopeLabel("Alice Martin", "fr"), "Alice Martin");

  assert.equal(humanApprovalActionLabel("Action project", "fr"), "Action sur projet");
  assert.equal(humanApprovalActionLabel("Action project", "en"), "Project action");
  assert.equal(humanApprovalActionLabel("Action global|scope_rev", "fr"), "Action globale");
  assert.equal(humanApprovalActionLabel("Action global|scope_rev", "en"), "Global action");
  assert.equal(humanApprovalActionLabel("High-impact action approval", "fr"), "Validation d’action sensible");
  assert.equal(humanApprovalActionLabel("Exécution git push", "fr"), "Exécution git push");
});

test("humanApprovalStatus traduit tous les statuts d’approbation en FR et EN", () => {
  assert.equal(humanApprovalStatus("pending", "fr"), "En attente");
  assert.equal(humanApprovalStatus("approved", "fr"), "Approuvée");
  assert.equal(humanApprovalStatus("denied", "fr"), "Refusée");
  assert.equal(humanApprovalStatus("expired", "fr"), "Expirée");

  assert.equal(humanApprovalStatus("pending", "en"), "Pending");
  assert.equal(humanApprovalStatus("approved", "en"), "Approved");
  assert.equal(humanApprovalStatus("denied", "en"), "Denied");
  assert.equal(humanApprovalStatus("expired", "en"), "Expired");
});

test("isPlural, pluralize et formatCount appliquent exactement la grammaire singulier/pluriel FR et EN", () => {
  assert.equal(isPlural(0, "fr"), false);
  assert.equal(isPlural(1, "fr"), false);
  assert.equal(isPlural(2, "fr"), true);
  assert.equal(isPlural(0, "en"), true);
  assert.equal(isPlural(1, "en"), false);
  assert.equal(isPlural(2, "en"), true);

  const ksForms = {
    fr: ["kill-switch actif", "kill-switches actifs"],
    en: ["active kill-switch", "active kill-switches"],
  };
  assert.equal(formatCount(0, "fr", ksForms), "0 kill-switch actif");
  assert.equal(formatCount(1, "fr", ksForms), "1 kill-switch actif");
  assert.equal(formatCount(2, "fr", ksForms), "2 kill-switches actifs");
  assert.equal(formatCount(0, "en", ksForms), "0 active kill-switches");
  assert.equal(formatCount(1, "en", ksForms), "1 active kill-switch");
  assert.equal(formatCount(2, "en", ksForms), "2 active kill-switches");

  const capForms = { fr: ["capacité", "capacités"], en: ["capability", "capabilities"] };
  assert.equal(formatCount(1, "fr", capForms), "1 capacité");
  assert.equal(formatCount(6, "fr", capForms), "6 capacités");
  assert.equal(formatCount(1, "en", capForms), "1 capability");
  assert.equal(formatCount(6, "en", capForms), "6 capabilities");

  const approvalForms = {
    fr: ["approbation en attente", "approbations en attente"],
    en: ["pending approval", "pending approvals"],
  };
  assert.equal(formatCount(0, "fr", approvalForms), "0 approbation en attente");
  assert.equal(formatCount(1, "fr", approvalForms), "1 approbation en attente");
  assert.equal(formatCount(3, "fr", approvalForms), "3 approbations en attente");
  assert.equal(formatCount(0, "en", approvalForms), "0 pending approvals");
  assert.equal(formatCount(1, "en", approvalForms), "1 pending approval");
  assert.equal(formatCount(3, "en", approvalForms), "3 pending approvals");

  assert.equal(pluralize(1n, "fr", { fr: ["session", "sessions"], en: ["session", "sessions"] }), "session");
  assert.equal(pluralize(0n, "en", { fr: ["session", "sessions"], en: ["session", "sessions"] }), "sessions");
});

test("humanEgressOwnerLabel, formatRevision et humanEgressStatus traduisent proprement les politiques réseau", () => {
  assert.equal(
    `${humanEgressOwnerLabel("Tenant ceiling", "fr")} · ${formatRevision("1", "fr")}`,
    "Plafond organisation · rév. 1",
  );
  assert.equal(
    `${humanEgressOwnerLabel("Tenant ceiling", "en")} · ${formatRevision("1", "en")}`,
    "Organization ceiling · rev 1",
  );
  assert.equal(humanEgressOwnerLabel("Session owner", "fr"), "Propriétaire de la session");
  assert.equal(humanEgressOwnerLabel("Tenant operator", "fr"), "Opérateur de l’organisation");
  assert.equal(humanEgressStatus("active", "fr"), "Active");
  assert.equal(humanEgressStatus("revoked", "fr"), "Révoquée");
  assert.equal(humanEgressStatus("expired", "fr"), "Expirée");
  assert.equal(humanEgressStatus("revoked", "en"), "Revoked");
});

test("états workers, brokers, attention, sessions, unités et build identity sont intégralement traduits FR/EN", () => {
  assert.equal(humanWorkerState("in_doubt", "fr"), "Incertain");
  assert.equal(humanWorkerState("start_issued", "en"), "Start issued");
  assert.equal(humanBrokerState("current", "fr"), "Bail courant");
  assert.equal(humanBrokerState("unseen", "fr"), "Heartbeat non reçu");
  assert.equal(humanBrokerState("clock_uncertain", "en"), "Clock uncertain");
  assert.equal(humanWorkerNetwork("none", "fr"), "Coupé (aucun)");
  assert.equal(humanWorkerNetwork("bridge", "en"), "Isolated bridge");
  assert.equal(humanResourceKind("project", "fr"), "Projet");
  assert.equal(humanResourceKind("project", "en"), "Project");
  assert.equal(humanAttentionKind("worker_oom_killed", "fr"), "Worker arrêté par manque de mémoire (OOM)");
  assert.equal(humanAttentionKind("broker_lease_stale", "en"), "Broker lease stale");
  assert.equal(humanConversationStatus("active", "fr"), "Actif");
  assert.equal(humanConversationStatus("closed", "en"), "Closed");
  assert.equal(humanDeliveryStep("acknowledged", "fr"), "Accusé par le client");
  assert.equal(humanDeliveryStep("acknowledged", "en"), "Acknowledged");
  assert.equal(humanContentProblem("too_long", "en"), "The instruction exceeds 8,192 UTF-8 bytes; shorten it before sending.");
  assert.equal(humanCapabilityLabel("approve_egress", "fr"), "Approbation des sorties réseau");
  assert.equal(humanCapabilityLabel("approve_egress", "en"), "Approve network egress");
  assert.equal(humanEventSource("guard_v1", "fr"), "Contrôle de politique");
  assert.equal(humanEventSource("guard_v1", "en"), "Policy guard");
  assert.equal(humanProviderLogoutStatus("not_attempted", "fr"), "déconnexion fournisseur non tentée");
  assert.equal(humanProviderLogoutStatus("not_attempted", "en"), "provider logout not attempted");

  assert.equal(formatGroupedInteger("6000", "fr"), "6\u202f000");
  assert.equal(formatGroupedInteger("6000", "en"), "6,000");
  assert.equal(formatGibibytes(String(3n * (1n << 30n)), "fr"), "3,0 Gio");
  assert.equal(formatGibibytes(String(3n * (1n << 30n)), "en"), "3.0 GiB");
  assert.equal(formatGibSeconds(String(2n * (1n << 30n) * 1_000_000_000n), "fr"), "2,0 Gio·s");
  assert.equal(formatGibSeconds(String(2n * (1n << 30n) * 1_000_000_000n), "en"), "2.0 GiB·s");
  assert.equal(formatPerSecond("5000000000", "en"), "5");

  assert.equal(humanConfigValue("rust_rules", "fr"), "Moteur Rust déterministe");
  assert.equal(humanConfigValue("rust_rules", "en"), "Deterministic Rust engine");
  assert.equal(humanConfigValue("docker,podman,kubernetes", "en"), "Docker, Podman, Kubernetes");

  const fe = { version: "0.0.1", build: { id: null, revision: null } };
  const okStatus = { schema_version: 1, product: "ai-guard", version: "0.0.1", component: "dashboard", build: { id: null, revision: null } };
  const enSum = identitySummary(fe, { dashboard: { kind: "available", identity: okStatus }, gateway: { kind: "available", identity: { ...okStatus, component: "gateway" } } }, "en");
  assert.equal(enSum.message, "Matching version · unknown build");
  const enRows = identityRows(fe, { dashboard: { kind: "loading" }, gateway: { kind: "unavailable", reason: "timeout" } }, "en");
  assert.equal(enRows[0].label, "Frontend");
  assert.equal(enRows[1].message, "Reading…");
  assert.equal(enRows[2].message, "Unavailable · request timed out");
});
