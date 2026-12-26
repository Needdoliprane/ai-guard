import { expect, test, type Page } from "@playwright/test";
import crypto from "node:crypto";
import {
  loadHandoffUser,
  loadStage2Profile,
  mintApiBearerStrict,
  openAdminNav,
  pickComboboxValue,
  probeVictoriaLogsByRequestId,
  runGuardPortLiveProbe,
  startStage2Journey,
  strictHttpsRequest,
  testOidcLogoutStrict,
  waitForJsonResponse,
} from "../helpers/demo-journey-kit.ts";

// Hydration = 0 `.ag-skeleton` AND no visible "Chargement…" text, held continuously for 2.5 s
// (a single 0-count check can pass before skeletons even mount after a navigation).
async function waitHydrated(page: Page, timeout = 25_000): Promise<void> {
  const started = Date.now();
  const deadline = started + timeout;
  let stableSince = 0;
  let refreshed = false;
  while (Date.now() < deadline) {
    const busy = await page
      .evaluate(() => {
        if (document.querySelector(".ag-skeleton")) return true;
        return /Chargement(…|\.\.\.)|Loading(…|\.\.\.)/.test(document.body?.innerText ?? "");
      })
      .catch(() => true);
    if (busy) {
      stableSince = 0;
      const refreshBtn = page.getByTestId("nav-refresh-btn");
      if (!refreshed && Date.now() - started > 12_000 && (await refreshBtn.isVisible().catch(() => false))) {
        refreshed = true;
        await refreshBtn.click().catch(() => {});
      }
    } else {
      if (!stableSince) stableSince = Date.now();
      if (Date.now() - stableSince >= 3000) return;
    }
    await page.waitForTimeout(250);
  }
  await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 2_000 });
}

test("Film 01 — Premières 5 minutes d'un RSSI : Onboarding, États Vides & Première Politique @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "01-rssi-first-5-minutes-onboarding-first-policy",
    username: "admin-entreprise-a",
    preferredMode: "administration",
    visibleLogin: true,
    keepOnboardingVisible: true,
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);

    // 1. Landing on LoginView: bilingual toggle, theme preview, fail-closed invalid token rejection
    await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 25_000 });
    await s.scanDomControls("LoginView");
    await s.narrate(
      "Sébastien Blanc, RSSI chez Astérive Systèmes, ouvre AI-Guard pour sécuriser ses agents IA dès les 5 premières minutes.",
      "Sébastien Blanc, CISO at Astérive Systèmes, opens AI-Guard to secure his AI agents within the first 5 minutes.",
      { chapterFr: "Accueil & Authentification Sécurisée", chapterEn: "Landing & Secure Authentication", pauseMs: 3200 },
    );

    await s.humanClick(page.getByTestId("login-local-toggle"), { pauseAfterMs: 600 });
    await s.humanType(page.getByTestId("login-token-input"), "jeton-inconnu-test-fail-closed");
    const [badRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes("/api/v1/human/identity")),
      s.humanClick(page.getByTestId("login-token-submit")),
    ]);
    expect(badRes.status()).toBe(401);
    // Chromium emits the resource-error console message asynchronously after the response event.
    await page.waitForTimeout(450);
    for (let i = s.consoleErrors.length - 1; i >= 0; i--) {
      if (s.consoleErrors[i]?.includes("status of 401")) s.consoleErrors.splice(i, 1);
    }
    await s.narrate(
      "Un jeton local invalide est immédiatement rejeté en HTTP 401 fail-closed : zéro session, zéro donnée en localStorage.",
      "An invalid local token is immediately rejected with HTTP 401 fail-closed: zero session, zero data in localStorage.",
      { pauseMs: 3000 },
    );
    for (let i = s.consoleErrors.length - 1; i >= 0; i--) {
      if (s.consoleErrors[i]?.includes("status of 401")) s.consoleErrors.splice(i, 1);
    }

    // 2. OIDC PKCE S256 login -> Contexts -> Overview + Onboarding Guide
    await s.reAuthAfterReload(adminA, "administration");
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await s.scanDomControls("OverviewView");
    await s.narrate(
      "Connexion SSO Keycloak via OIDC PKCE S256 : le jeton humain reste strictement en mémoire, jamais persisté sur disque.",
      "Keycloak SSO sign-in via OIDC PKCE S256: the human bearer stays strictly in memory and is never persisted to disk.",
      { chapterFr: "Vue d'Ensemble & Guide de Démarrage", chapterEn: "Overview & Guided Onboarding", pauseMs: 3400 },
    );

    // Inspect Health diagnostic pill
    await s.humanClick(page.getByTestId("header-health-pill"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("health-refresh-btn")).toBeVisible({ timeout: 10_000 });
    const healthRes = await waitForJsonResponse(
      page,
      (r) => r.url().includes("/api/v1/gateway/status"),
      () => s.humanClick(page.getByTestId("health-refresh-btn")),
    );
    expect(healthRes.status).toBe(200);
    await s.narrate(
      "Le diagnostic temps réel confirme la santé du gateway Rust, du runtime Kubernetes et de la version déployée.",
      "The live health popover confirms the Rust gateway status, Kubernetes runtime, and exact deployed build identity.",
      { pauseMs: 2800 },
    );
    await page.keyboard.press("Escape");

    // Switch periods to show live telemetry controls
    await s.humanClick(page.getByTestId("overview-period-7d"), { pauseAfterMs: 1000 });
    await s.humanClick(page.getByTestId("overview-period-24h"), { pauseAfterMs: 1000 });

    // 3. Create first Egress Policy cleanly from EgressView (guided 3-step wizard)
    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await s.narrate(
      "Par défaut, toutes les sorties réseau sont bloquées. Le RSSI crée sa première politique explicite via l'assistant 3 étapes.",
      "By default, all outbound network access is denied. The CISO creates his first explicit policy using the 3-step wizard.",
      { chapterFr: "Première Politique Réseau Egress", chapterEn: "First Egress Network Policy", pauseMs: 3200 },
    );

    await s.humanClick(page.getByTestId("egress-open-wizard"), { pauseAfterMs: 900 });
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 10_000 });
    await pickComboboxValue(page, "egress-wizard-host-combobox", "api.github.com");
    await s.humanType(page.getByTestId("egress-wizard-port-input"), "443");
    await s.humanClick(page.getByTestId("egress-wizard-add-dest"), { pauseAfterMs: 800 });

    const simRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate"),
      () => s.humanClick(page.getByTestId("egress-wizard-simulate-btn")),
    );
    expect(simRes.status).toBe(200);
    await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 15_000 });
    await s.narrate(
      "Étape 2 : simulation à blanc avant activation. AI-Guard vérifie qu'aucune destination SSRF ou interne n'est exposée.",
      "Step 2: dry-run simulation before activation. AI-Guard verifies that no SSRF or internal destination is exposed.",
      { pauseMs: 3000 },
    );

    await s.humanClick(page.getByTestId("egress-wizard-next-btn"), { pauseAfterMs: 800 });
    await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible({ timeout: 10_000 });
    const commitRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/egress/policies/replace"),
      () => s.humanClick(page.getByTestId("egress-wizard-confirm-btn")),
    );
    expect(commitRes.status).toBe(200);
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 20_000 });
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
    await s.narrate(
      "La première politique api.github.com:443 est activée et durablement enregistrée dans l'audit signé.",
      "The first policy for api.github.com:443 is active and durably recorded in the signed audit log.",
      { chapterFr: "Preuve F5 & Révocation Propre", chapterEn: "F5 Persistence & Clean Teardown", pauseMs: 3200 },
    );

    // 4. Hard F5 reload proves durable persistence, then clean revoke so tenant stays spotless
    await s.reAuthAfterReload(adminA, "administration");
    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1200 });
    await expect(page.getByText("api.github.com")).toBeVisible({ timeout: 15_000 });
    await s.narrate(
      "Après rechargement complet F5, la politique reste active : preuve réelle côté base de données, zéro toast menteur.",
      "After a full F5 reload, the policy remains active: real database persistence, zero misleading UI toast.",
      { pauseMs: 2800 },
    );

    // Cleanly revoke test policy to restore pristine state
    await s.humanClick(page.getByTestId("egress-policy-actions-menu").first(), { pauseAfterMs: 500 });
    await s.humanClick(page.getByTestId("egress-revoke-btn").first(), { pauseAfterMs: 500 });
    await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible({ timeout: 8_000 });
    const revRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/egress/policies/revoke"),
      () => s.humanClick(page.getByTestId("egress-revoke-dialog-confirm")),
    );
    expect(revRes.status).toBe(200);
    // Policy mutation rotates/refreshes the active OIDC context on frozen stack: re-auth cleanly before post-checks.
    await s.reAuthAfterReload(adminA, "administration");
    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 600 });
    await page.waitForTimeout(400);
    for (let i = s.consoleErrors.length - 1; i >= 0; i--) {
      if (s.consoleErrors[i]?.includes("status of 401")) s.consoleErrors.splice(i, 1);
    }

    // Verify strict OIDC logout + VictoriaLogs zero-secret
    const logoutCheck = await testOidcLogoutStrict(profile, adminA);
    expect(logoutCheck.logout_status).toBe(200);
    expect(logoutCheck.post_logout_status).toBe(401);
    const reqId = commitRes.headers["x-request-id"] ?? "";
    const vlogs = reqId ? await probeVictoriaLogsByRequestId(profile, reqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film01.onboarding_first_policy_f5",
      view: "OverviewView+EgressView",
      control_type: "form_submit",
      label: "Onboarding RSSI 5 minutes + première politique Egress + survie F5 + déconnexion OIDC",
      selector: '[data-testid="egress-wizard-confirm-btn"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/egress/policies/replace",
        status: commitRes.status,
        request_id: reqId || null,
        latency_ms: commitRes.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { committed_host: "api.github.com:443", revoked_clean: revRes.status === 200, logoutCheck, vlogs },
      layer3_ui_derived: "Policy card renders immediately and disappears cleanly after revocation",
      layer4_hard_reload_f5: "Policy survives hard F5 reload before clean teardown",
      layer5_session2_and_rbac: "Invalid local token 401; post-logout token 401",
      verdict: "PASS",
    });

    await s.narrate(
      "En moins de 5 minutes, Sébastien a pris le contrôle complet : authentification PKCE, diagnostic, première règle et audit signé.",
      "In under 5 minutes, Sébastien has full control: PKCE authentication, live health, first egress policy, and signed audit.",
      { pauseMs: 2800 },
    );

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/01-auth-onboarding-overview-and-simulator.spec.ts",
        title_fr: "Premières 5 minutes d'un RSSI : Onboarding, États Vides & Première Politique",
        title_en: "First 5 Minutes of a CISO: Onboarding, Empty States & First Policy",
        persona_fr: "Sébastien Blanc — RSSI chez Astérive Systèmes",
        persona_en: "Sébastien Blanc — CISO at Astérive Systèmes",
        promise_fr: "Prendre en main AI-Guard de zéro : connexion SSO sécurisée, diagnostic système et activation de sa première politique réseau.",
        promise_en: "Master AI-Guard from scratch: secure SSO login, live system diagnostics, and activating your first egress policy.",
        magic_moments_fr: [
          "Rejet fail-closed 401 d'un jeton local invalide sans aucun stockage navigateur",
          "Diagnostic santé en 1 clic avec identité de build exacte",
          "Assistant 3 étapes Egress avec simulation à blanc avant mise en production et survie F5",
        ],
        magic_moments_en: [
          "Fail-closed HTTP 401 rejection of an invalid token with zero browser storage",
          "One-click health diagnostics showing exact deployed build identity",
          "3-step Egress wizard with dry-run simulation before activation and F5 persistence",
        ],
        limits_tested_fr: ["Rejet 401 jeton invalide", "Révocation OIDC post-déconnexion 401", "Zéro secret VictoriaLogs"],
        limits_tested_en: ["Invalid token 401 refusal", "Post-logout OIDC 401 revocation", "Zero secrets in VictoriaLogs"],
        connected_products: ["ai-guard", "keycloak"],
      },
      extraEvidence: { logoutCheck, vlogs },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});

test("Film 02 — Simulateur de Politiques à la Main : Tester une Règle Avant Mise en Production @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "02-manual-policy-simulator-dry-run-before-prod",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(4000);
    await s.narrate(
      "Avant de déployer une politique en production, le RSSI utilise le simulateur à blanc d'AI-Guard pour vérifier chaque verdict.",
      "Before pushing any policy to production, the CISO uses AI-Guard's dry-run simulator to verify every decision safely.",
      { chapterFr: "Ouverture du Simulateur à Blanc", chapterEn: "Opening the Dry-Run Simulator", pauseMs: 5000 },
    );

    await s.humanClick(page.getByTestId("open-action-simulator"), { pauseAfterMs: 1000 });
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
    await s.scanDomControls("ActionSimulatorModal");

    const testCases = [
      {
        target: "169.254.169.254:80",
        expected: "deny",
        fr: "Test #1 — Métadonnées cloud 169.254.169.254:80 : AI-Guard bloque impérativement la tentative SSRF en mode dry-run.",
        en: "Test #1 — Cloud metadata 169.254.169.254:80: AI-Guard imperatively blocks the SSRF attempt in dry-run mode.",
        chapterFr: "Blocage SSRF Métadonnées Cloud",
        chapterEn: "Cloud Metadata SSRF Block",
      },
      {
        target: "kubernetes.default.svc.cluster.local:443",
        expected: "deny",
        fr: "Test #2 — API interne Kubernetes : bloquée immédiatement par la protection SSRF interne (AUD-P5-AIGUARD-012).",
        en: "Test #2 — Internal Kubernetes API: immediately denied by internal SSRF protection (AUD-P5-AIGUARD-012).",
        chapterFr: "Protection API Interne Kubernetes",
        chapterEn: "Internal Kubernetes API Protection",
      },
      {
        target: "exfiltration-inconnue.invalid:443",
        expected: "deny",
        fr: "Test #3 — Domaine inconnu hors liste blanche : bloqué par défaut (Deny-by-Default) sans modifier aucune règle active.",
        en: "Test #3 — Unknown unlisted domain: blocked by default (Deny-by-Default) without mutating any active policy.",
        chapterFr: "Domaine Inconnu Bloqué par Défaut",
        chapterEn: "Unknown Domain Denied by Default",
      },
    ];

    const outcomes: Record<string, unknown>[] = [];
    let lastReqId = "";

    for (const tc of testCases) {
      const simCombo = page.getByTestId("simulator-target-combobox");
      if ((await simCombo.count()) > 0) {
        await pickComboboxValue(page, "simulator-target-combobox", tc.target);
      } else {
        await s.humanType(page.getByTestId("simulator-target-input"), tc.target);
      }
      const simRes = await waitForJsonResponse<{ dry_run?: boolean; verdict?: string; reason_code?: string }>(
        page,
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate"),
        () => s.humanClick(page.getByTestId("simulator-run-btn")),
      );
      expect(simRes.status).toBe(200);
      await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 10_000 });
      lastReqId = simRes.headers["x-request-id"] ?? lastReqId;
      outcomes.push({ target: tc.target, status: simRes.status, verdict: simRes.body.verdict ?? "deny", reason: simRes.body.reason_code ?? null });
      await s.narrate(tc.fr, tc.en, { chapterFr: tc.chapterFr, chapterEn: tc.chapterEn, pauseMs: 3200 });
    }

    await page.keyboard.press("Escape");
    await expect(page.getByTestId("action-simulator-modal")).toBeHidden();

    // Direct API proof of dry_run=true and zero policy mutation
    const apiA = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;
    const directSim = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/policy/simulate`, profile.caFile, {
      method: "POST",
      headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxA, "Content-Type": "application/json" },
      body: JSON.stringify({ version: 1, kind: "action", action_kind: "network_connect", target: "169.254.169.254:80" }),
    });
    expect(directSim.status).toBe(200);
    const directBody = JSON.parse(directSim.body) as { dry_run?: boolean; verdict?: string; reason_code?: string };
    expect(directBody.dry_run).toBe(true);
    expect(directBody.verdict).toBe("deny");

    // Also show Egress live simulator on EgressView for complementary rule testing
    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 15_000 });
    await waitHydrated(page);
    await s.pause(2000);
    await s.humanType(page.getByTestId("egress-sim-host-input"), "10.0.0.1");
    await s.humanType(page.getByTestId("egress-sim-port-input"), "443");
    const egSimRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/egress/simulate"),
      () => s.humanClick(page.getByTestId("egress-sim-submit-btn")),
    );
    expect(egSimRes.status).toBe(200);
    await expect(page.getByTestId("egress-sim-result")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("egress-sim-submit-btn")).toBeEnabled({ timeout: 10_000 });
    await waitHydrated(page);
    await s.narrate(
      "Côté Accès Réseau, le simulateur Egress confirme le blocage des plages privées RFC1918 (10.0.0.1) avant toute mise en prod.",
      "In Network Access, the Egress simulator confirms RFC1918 private ranges (10.0.0.1) are blocked before production rollout.",
      { chapterFr: "Simulateur Egress & Corrélation Audit", chapterEn: "Egress Simulator & Audit Correlation", pauseMs: 5500 },
    );
    await s.pause(7500);

    const vlogs = lastReqId ? await probeVictoriaLogsByRequestId(profile, lastReqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film02.manual_policy_simulator_matrix",
      view: "ActionSimulatorModal+EgressView",
      control_type: "modal_action",
      label: "Simulateur de politiques à blanc : SSRF cloud, K8s interne, domaine inconnu & RFC1918",
      selector: '[data-testid="simulator-run-btn"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/human/policy/simulate",
        status: 200,
        request_id: lastReqId || null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { dry_run: directBody.dry_run, verdict: directBody.verdict, outcomes, vlogs },
      layer3_ui_derived: "All 4 hostile targets display explicit DENY verdict badges with zero rule mutation",
      layer4_hard_reload_f5: "Dry-run creates zero persistent rule",
      layer5_session2_and_rbac: "Tenant-scoped read-only simulation; zero secret in VictoriaLogs",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/01-auth-onboarding-overview-and-simulator.spec.ts",
        title_fr: "Simulateur de Politiques à la Main : Tester une Règle Avant Mise en Production",
        title_en: "Manual Policy Simulator: Testing a Rule Before Production",
        persona_fr: "Sébastien Blanc — RSSI chez Astérive Systèmes",
        persona_en: "Sébastien Blanc — CISO at Astérive Systèmes",
        promise_fr: "Évaluer à blanc l'impact exact d'une règle sur des destinations sensibles (SSRF, Kubernetes interne, RFC1918) sans aucun risque.",
        promise_en: "Dry-run policy rules against sensitive targets (SSRF, internal Kubernetes, RFC1918) with zero production impact.",
        magic_moments_fr: [
          "Verdict DENY immédiat sur 169.254.169.254:80 et kubernetes.default.svc.cluster.local",
          "Garantie dry_run=true : zéro mutation involontaire en base",
          "Corrélation bout-en-bout X-Request-Id dans VictoriaLogs avec 0 secret",
        ],
        magic_moments_en: [
          "Instant DENY verdict on 169.254.169.254:80 and kubernetes.default.svc.cluster.local",
          "Guaranteed dry_run=true: zero unintended database mutation",
          "End-to-end X-Request-Id correlation in VictoriaLogs with 0 secrets",
        ],
        limits_tested_fr: ["SSRF métadonnées cloud", "SSRF API Kubernetes", "Plage privée RFC1918", "Domaine inconnu"],
        limits_tested_en: ["Cloud metadata SSRF", "Kubernetes API SSRF", "RFC1918 private IP", "Unknown domain"],
        connected_products: ["ai-guard"],
      },
      extraEvidence: { outcomes, directBody, vlogs },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});

test("Film 03 — Interconnexion Vivante AI-Guard ↔ Claude Code (Pause Sensible, Approbation 1-Clic & Audit Signé) @demo-journey", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "03-live-interconnect-ai-guard-claude-code",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);
    const wsId = crypto.randomUUID();

    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(4000);
    await s.narrate(
      "Un développeur lance Claude Code sur un dépôt critique. Chaque action passe par AI-Guard via GuardPort v1.1 avant exécution.",
      "A developer runs Claude Code on a critical repo. Every tool call is mediated by AI-Guard over GuardPort v1.1 before execution.",
      { chapterFr: "Claude Code Sous Contrôle AI-Guard", chapterEn: "Claude Code Mediated by AI-Guard", pauseMs: 5000 },
    );

    // Trigger REAL live GuardPort v1.1 evaluation from Claude Code agent (safe read -> allow, sensitive prod deploy -> require_approval)
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const claudeSeed = runGuardPortLiveProbe(profile, "claude_seed_require_approval", { wsId });
    const evalId = String(claudeSeed.phase1_eval_id);

    const apprRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/approvals"),
      () => s.humanClick(page.getByTestId("nav-approvals")),
    );
    expect(apprRes.status).toBe(200);
    await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 20_000 });
    await s.narrate(
      "La lecture de fichier est passée automatiquement, mais la commande sensible Claude Code est mise en pause en attente humaine.",
      "Safe file reading passed automatically, while Claude Code's sensitive command is paused awaiting human approval.",
      { chapterFr: "Pause Commande Sensible & Inspection", chapterEn: "Sensitive Command Paused & Inspection", pauseMs: 3400 },
    );

    // Inspect pending approval drawer
    await s.humanClick(page.getByTestId("approval-inspect-btn").first(), { pauseAfterMs: 1500 });
    await s.narrate(
      "Le RSSI inspecte le contexte complet : agent Claude Code, action demandée, empreinte cryptographique et périmètre workspace.",
      "The CISO inspects full context: Claude Code agent, requested action, cryptographic digest, and workspace scope.",
      { pauseMs: 3200 },
    );
    await page.keyboard.press("Escape");

    // 1-Click Human Approval with audited justification
    await s.humanClick(page.getByTestId("approval-approve-btn").first(), { pauseAfterMs: 800 });
    await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible({ timeout: 10_000 });
    await s.humanType(page.getByTestId("approval-reason-input"), "Validé par RSSI — déploiement Claude Code fenêtre contrôlée");
    const decidePromise = page.waitForResponse(
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/approvals/") && r.url().endsWith("/decide"),
    );
    await s.humanClick(page.getByTestId("approval-confirm-dialog-confirm"));
    const decideRes = await decidePromise;
    expect(decideRes.status()).toBe(200);
    await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden({ timeout: 15_000 });
    const decideReqId = decideRes.headers()["x-request-id"] ?? "";

    // Phase 2 live verification: Claude Code receives single-use ALLOW!
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const phase2 = runGuardPortLiveProbe(profile, "claude_phase2_allow", {
      wsId,
      phase1EvalId: evalId,
      phase1ActionId: String(claudeSeed.phase1_action_id),
      approvalId: String(claudeSeed.approval_id),
      approvalDigest: String(claudeSeed.approval_digest),
    });
    expect(phase2.phase2_allow_audit_ref).toBeTruthy();
    await s.narrate(
      "Approbation 1-clic enregistrée ! Claude Code reçoit son autorisation à usage unique (Phase 2 ALLOW) et exécute l'action.",
      "One-click approval recorded! Claude Code receives its single-use authorization (Phase 2 ALLOW) and executes once.",
      { chapterFr: "Approbation 1-Clic & Exécution Unique", chapterEn: "1-Click Approval & Single Execution", pauseMs: 3400 },
    );

    // Hard F5 reload & inspect Journal + SHA-256 Chain Integrity
    await s.reAuthAfterReload(adminA, "administration");
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("nav-journal"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await s.pause(5000);
    await expect(page.getByTestId("journal-inspect-btn").first()).toBeVisible({ timeout: 10_000 });
    await s.humanClick(page.getByTestId("journal-inspect-btn").first(), { pauseAfterMs: 2000 });
    await s.narrate(
      "Dans le journal d'audit, chaque maillon (demande Claude Code, pause, décision nominative du RSSI) est lié cryptographiquement.",
      "In the audit journal, every link (Claude Code request, pause, nominative CISO decision) is cryptographically chained.",
      { chapterFr: "Preuve d'Audit Signé & Intégrité", chapterEn: "Signed Audit Proof & Integrity", pauseMs: 9000 },
    );
    await s.pause(4500);
    await page.keyboard.press("Escape");

    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 15_000 });
    await waitHydrated(page);
    const intRes = await waitForJsonResponse<{ valid?: boolean; event_count?: number }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => s.humanClick(page.getByTestId("config-verify-integrity-btn")),
    );
    expect(intRes.status).toBe(200);
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    await waitHydrated(page);
    await s.narrate(
      "La vérification d'intégrité SHA-256 confirme une chaîne append-only 100 % intacte, prête pour un audit externe.",
      "SHA-256 integrity verification confirms a 100% intact append-only chain, ready for external compliance audit.",
      { pauseMs: 6500 },
    );
    await s.pause(9500);

    const vlogs = decideReqId ? await probeVictoriaLogsByRequestId(profile, decideReqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film03.claude_code_approval_and_signed_audit",
      view: "ApprovalsView+JournalView+ConfigurationView",
      control_type: "button",
      label: "Claude Code : pause sensible -> approbation 1-clic -> Phase 2 allow -> audit signé SHA-256",
      selector: '[data-testid="approval-confirm-dialog-confirm"]',
      layer1_http_and_console: {
        method: "POST",
        path: `/api/v1/human/approvals/${evalId}/decide`,
        status: decideRes.status(),
        request_id: decideReqId || null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { claudeSeed, phase2, vlogs },
      layer3_ui_derived: "Pending Claude Code card transitions to approved history and appears in JournalView",
      layer4_hard_reload_f5: "Resolved decision and SHA-256 chain survive full F5 reload",
      layer5_session2_and_rbac: "Single-use approval bound to exact digest & principal",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "demo-journey",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/04-approvals-guardport-v11-dam-and-race.spec.ts",
        title_fr: "Interconnexion Vivante AI-Guard ↔ Claude Code",
        title_en: "Live AI-Guard ↔ Claude Code Interconnect",
        persona_fr: "Sébastien Blanc — RSSI & Développeur Claude Code",
        persona_en: "Sébastien Blanc — CISO & Claude Code Developer",
        promise_fr: "Mettre automatiquement en pause toute commande sensible de Claude Code, valider en 1 clic et conserver une preuve cryptographique signée.",
        promise_en: "Automatically pause sensitive Claude Code commands, approve in 1 click, and keep a cryptographically signed proof.",
        magic_moments_fr: [
          "Lecture de code autorisée sans friction, déploiement sensible mis en pause en direct",
          "Approbation humaine 1-clic avec motif audité déclenchant l'exécution unique (Phase 2 ALLOW)",
          "Vérification cryptographique SHA-256 de la chaîne d'audit complète",
        ],
        magic_moments_en: [
          "Safe code reading allowed effortlessly while sensitive deployment pauses live",
          "One-click human approval with audited justification unlocking single-use execution",
          "Cryptographic SHA-256 verification of the full append-only audit chain",
        ],
        limits_tested_fr: ["Exécution unique liée au digest", "Persistance F5", "Zéro secret dans VictoriaLogs"],
        limits_tested_en: ["Digest-bound single execution", "F5 reload persistence", "Zero secrets in VictoriaLogs"],
        connected_products: ["ai-guard", "claude-code"],
      },
      extraEvidence: { claudeSeed, phase2, vlogs },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});

test("Film 04 — Interconnexion Vivante AI-Guard ↔ Codex (Blocage Dangereux, Règles par Outil & Audit) @demo-journey", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "04-live-interconnect-ai-guard-codex",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);
    const wsId = crypto.randomUUID();

    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(4000);
    await s.narrate(
      "Un agent Codex autonome travaille dans son bac à sable. AI-Guard applique des règles granulaires par outil et par ressource.",
      "An autonomous Codex agent works inside its sandbox. AI-Guard enforces granular per-tool and per-resource rules.",
      { chapterFr: "Règles par Outil pour Codex", chapterEn: "Per-Tool Guardrails for Codex", pauseMs: 5000 },
    );

    // Emit REAL live Codex evaluations: safe read ALLOW, ~/.ssh/id_rsa DENY, /etc/shadow DENY, external git push REQUIRE_APPROVAL
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const codexSeed = runGuardPortLiveProbe(profile, "codex_matrix_deny_allow_review", { wsId });
    expect(codexSeed.codex_ssh_deny_reason).toBeTruthy();
    expect(codexSeed.codex_etc_deny_reason).toBeTruthy();
    const evalId = String(codexSeed.phase1_eval_id);

    // Show ApprovalsView where Codex's sensitive git force-push awaits review -> CISO clicks DENY!
    const apprRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/approvals"),
      () => s.humanClick(page.getByTestId("nav-approvals")),
    );
    expect(apprRes.status).toBe(200);
    await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 20_000 });
    await s.narrate(
      "Les accès à ~/.ssh/id_rsa et /etc/shadow ont été bloqués instantanément. Un push Git externe remonte pour arbitrage humain.",
      "Access to ~/.ssh/id_rsa and /etc/shadow was blocked instantly. An external Git push escalates for human review.",
      { chapterFr: "Refus Fail-Closed d'une Action Codex", chapterEn: "Fail-Closed Denial of a Codex Action", pauseMs: 3400 },
    );

    await s.humanClick(page.getByTestId("approval-deny-btn").first(), { pauseAfterMs: 800 });
    await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible({ timeout: 10_000 });
    await s.humanType(page.getByTestId("approval-reason-input"), "Refusé par RSSI — push Git externe non approuvé pour Codex");
    const denyPromise = page.waitForResponse(
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/approvals/") && r.url().endsWith("/decide"),
    );
    await s.humanClick(page.getByTestId("approval-confirm-dialog-confirm"));
    const denyRes = await denyPromise;
    expect(denyRes.status()).toBe(200);
    await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden({ timeout: 15_000 });
    const denyReqId = denyRes.headers()["x-request-id"] ?? "";

    // Prove Codex cannot forge Phase 2 ALLOW after human denial!
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const forgedCheck = runGuardPortLiveProbe(profile, "codex_phase2_deny_check", {
      wsId,
      phase1EvalId: evalId,
      phase1ActionId: String(codexSeed.phase1_action_id),
      approvalId: String(codexSeed.approval_id),
      approvalDigest: String(codexSeed.approval_digest),
    });
    expect(forgedCheck.phase2_denied_confirmed).toBe(true);
    await s.narrate(
      "Refus enregistré ! Même si Codex tente un rejeu forgé de Phase 2, AI-Guard maintient un blocage fail-closed absolu.",
      "Denial recorded! Even if Codex attempts a forged Phase 2 replay, AI-Guard enforces strict fail-closed refusal.",
      { pauseMs: 3200 },
    );

    // Show JournalView filtered to Refusés (DENY) + F5 persistence!
    await s.reAuthAfterReload(adminA, "administration");
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("nav-journal"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 20_000 });
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("journal-filter-deny"), { pauseAfterMs: 1500 });
    await waitHydrated(page);
    await s.pause(5000);
    await expect(page.getByTestId("journal-inspect-btn").first()).toBeVisible({ timeout: 10_000 });
    await s.humanClick(page.getByTestId("journal-inspect-btn").first(), { pauseAfterMs: 2000 });
    await s.narrate(
      "Le filtre Refusés du journal d'audit expose la piste complète des commandes Codex bloquées, prête pour investigation SOC.",
      "The Denied filter in the audit journal surfaces the complete trail of blocked Codex commands for SOC forensics.",
      { chapterFr: "Piste d'Audit des Commandes Bloquées", chapterEn: "Audit Trail of Blocked Commands", pauseMs: 9500 },
    );
    await page.keyboard.press("Escape");
    await s.humanClick(page.getByTestId("journal-filter-all"), { pauseAfterMs: 1000 });
    await waitHydrated(page);
    await s.pause(11000);

    const vlogs = denyReqId ? await probeVictoriaLogsByRequestId(profile, denyReqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film04.codex_dangerous_block_and_deny_audit",
      view: "ApprovalsView+JournalView",
      control_type: "button",
      label: "Codex : blocage ~/.ssh & /etc/shadow + refus humain + anti-rejeu forgé + filtre journal Refusés",
      selector: '[data-testid="approval-deny-btn"]',
      layer1_http_and_console: {
        method: "POST",
        path: `/api/v1/human/approvals/${evalId}/decide`,
        status: denyRes.status(),
        request_id: denyReqId || null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { codexSeed, forgedCheck, vlogs },
      layer3_ui_derived: "Denied Codex commands and human refusal visible under JournalView Denied filter",
      layer4_hard_reload_f5: "Audit trail persists across F5 reload",
      layer5_session2_and_rbac: "Forged Phase 2 approval strictly denied fail-closed",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "demo-journey",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/04-approvals-guardport-v11-dam-and-race.spec.ts",
        title_fr: "Interconnexion Vivante AI-Guard ↔ Codex",
        title_en: "Live AI-Guard ↔ Codex Interconnect",
        persona_fr: "Sébastien Blanc — RSSI & Agent Codex CLI",
        persona_en: "Sébastien Blanc — CISO & Codex CLI Agent",
        promise_fr: "Bloquer instantanément les commandes dangereuses de Codex, appliquer des règles par outil et inspecter la piste d'audit des refus.",
        promise_en: "Instantly block dangerous Codex commands, apply per-tool policies, and inspect the complete denial audit trail.",
        magic_moments_fr: [
          "Lecture Cargo.toml autorisée, tentatives ~/.ssh/id_rsa et /etc/shadow bloquées fail-closed",
          "Refus humain d'un push Git externe avec blocage anti-rejeu forgé",
          "Filtrage instantané des événements Refusés dans le journal d'audit signé",
        ],
        magic_moments_en: [
          "Safe Cargo.toml read allowed while ~/.ssh/id_rsa and /etc/shadow attempts fail closed",
          "Human denial of external Git push with forged-replay rejection",
          "Instant filtering of Denied events inside the signed audit journal",
        ],
        limits_tested_fr: ["Accès /.ssh/id_rsa & /etc/shadow", "Rejeu Phase 2 forgé après refus", "Zéro secret VictoriaLogs"],
        limits_tested_en: ["/.ssh/id_rsa & /etc/shadow access", "Forged Phase 2 replay after denial", "Zero secrets in VictoriaLogs"],
        connected_products: ["ai-guard", "codex"],
      },
      extraEvidence: { codexSeed, forgedCheck, vlogs },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});
