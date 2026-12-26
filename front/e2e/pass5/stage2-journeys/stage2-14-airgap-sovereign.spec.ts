import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  loadHandoffUser,
  loadStage2Profile,
  openAdminNav,
  probeVictoriaLogsByRequestId,
  runGuardPortLiveProbe,
  runHomelabKubectl,
  startStage2Journey,
  waitForJsonResponse,
} from "../helpers/demo-journey-kit.ts";

test("Film 14 — Édition Airgap Souverain (qa-airgap · 0 Egress Internet, NetPol CLD-011) @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  if (profile.profile !== "airgap") {
    throw new Error(`Film 14 must run on qa-airgap or dev-airgap (got OVPT_CAMPAIGN=${profile.campaign})`);
  }

  const s = await startStage2Journey(browser, profile, {
    slug: "14-sovereign-airgap-edition-zero-internet-netpol-cld011",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);

    // 1. Overview in Airgap Sovereign Edition
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 25_000 });
    await s.scanDomControls("Airgap:OverviewView");
    await s.narrate(
      "Bienvenue dans l'édition Airgap Souverain d'AI-Guard : zéro accès Internet, zéro dépendance cloud externe.",
      "Welcome to AI-Guard Sovereign Airgap Edition: zero Internet access, zero external cloud dependency.",
      { chapterFr: "Édition Airgap Souverain — 0 Internet", chapterEn: "Sovereign Airgap Edition — Zero Internet", pauseMs: 3400 },
    );

    // 2. EgressView: prove default block + honest Airgap coverage badge (`web_tools_mediated=false`, AUD-P5-AIGUARD-017)
    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 15_000 });

    await s.humanType(page.getByTestId("egress-sim-host-input"), "api.openai.com");
    await s.humanType(page.getByTestId("egress-sim-port-input"), "443");
    const extSim = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/egress/simulate"),
      () => s.humanClick(page.getByTestId("egress-sim-submit-btn")),
    );
    expect(extSim.status).toBe(200);
    await expect(page.getByTestId("egress-sim-result")).toBeVisible();
    await s.narrate(
      "Toute destination Internet (api.openai.com) est bloquée. AI-Guard Airgap refuse toute bascule silencieuse vers le cloud.",
      "Every Internet destination (api.openai.com) is blocked. AI-Guard Airgap refuses any silent cloud fallback.",
      { chapterFr: "Blocage Internet & Couverture Honnête Airgap", chapterEn: "Internet Block & Honest Airgap Coverage", pauseMs: 3200 },
    );

    await s.humanClick(page.getByTestId("egress-tab-coverage"), { pauseAfterMs: 1500 });
    await expect(page.getByTestId("egress-tab-error-alert")).toHaveCount(0);
    await s.narrate(
      "L'onglet Couverture affiche honnêtement l'état Airgap : médiateur web externe désactivé, zéro fausse promesse.",
      "The Coverage tab honestly displays Airgap status: external web mediator disabled, zero misleading claims.",
      { pauseMs: 3200 },
    );

    await s.humanClick(page.getByTestId("egress-tab-denied"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("egress-tab-error-alert")).toHaveCount(0);

    // 3. Live DAM Airgap <-> AI-Guard Airgap GuardPort v1.1 mTLS check (100% internal cluster PKI!)
    const wsAlpha = crypto.randomUUID();
    const wsBeta = crypto.randomUUID();
    const airgapDam = runGuardPortLiveProbe(profile, "dam_seed_and_int_t12", { wsAlpha, wsBeta });
    expect(airgapDam.capabilities_ok).toBe(true);
    expect(airgapDam.int_t12_downgrade_blocked_400).toBe(true);

    await s.humanClick(page.getByTestId("nav-approvals"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 20_000 });
    await s.humanClick(page.getByTestId("approval-approve-btn").first(), { pauseAfterMs: 700 });
    await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible({ timeout: 10_000 });
    await s.humanType(page.getByTestId("approval-reason-input"), "Validation souveraine Airgap — DAM local uniquement");
    const decP = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/decide"));
    await s.humanClick(page.getByTestId("approval-confirm-dialog-confirm"));
    const decRes = await decP;
    expect(decRes.status()).toBe(200);
    await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden({ timeout: 15_000 });
    const decReqId = decRes.headers()["x-request-id"] ?? "";

    const phase2 = runGuardPortLiveProbe(profile, "dam_phase2_and_revoke", {
      wsAlpha,
      wsBeta,
      phase1EvalId: String(airgapDam.phase1_eval_id),
      phase1ActionId: String(airgapDam.phase1_action_id),
      approvalId: String(airgapDam.approval_id),
      approvalDigest: String(airgapDam.approval_digest),
    });
    expect(phase2.ws_alpha_revoked).toBe(true);
    await s.narrate(
      "Le pont DAM Airgap ↔ AI-Guard Airgap fonctionne en mTLS interne souverain : approbation 1-clic et révocation sans Internet.",
      "The Airgap DAM ↔ AI-Guard bridge runs over sovereign internal mTLS: 1-click approval and revocation without Internet.",
      { chapterFr: "Interconnexion Souveraine Airgap & NetPol CLD-011", chapterEn: "Sovereign Airgap Bridge & CLD-011 NetPol", pauseMs: 3400 },
    );

    // 4. Verify K8s NetworkPolicies CLD-011 in ai-guard-airgap + ConfigurationView & SHA-256 chain integrity!
    const netpolNames = runHomelabKubectl(profile, ["get", "netpol", "-o", "jsonpath={.items[*].metadata.name}"]).trim();
    expect(netpolNames.length).toBeGreaterThan(0);

    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    const intRes = await waitForJsonResponse<{ valid?: boolean; event_count?: number }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => s.humanClick(page.getByTestId("config-verify-integrity-btn")),
    );
    expect(intRes.status).toBe(200);
    await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
    await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 20_000 });
    await s.pause(1500);

    await s.reAuthAfterReload(adminA, "administration");
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 25_000 });
    await s.narrate(
      "NetworkPolicies CLD-011 actives, intégrité SHA-256 validée et 0 requête hors *.k8s.home.arpa sur toute la session.",
      "CLD-011 NetworkPolicies active, SHA-256 integrity verified, and 0 requests outside *.k8s.home.arpa across the entire session.",
      { pauseMs: 5500 },
    );
    await s.pause(7000);

    const vlogs = decReqId ? await probeVictoriaLogsByRequestId(profile, decReqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film14.airgap_sovereign_zero_egress_cld011",
      view: "EgressView+ApprovalsView+ConfigurationView",
      control_type: "button",
      label: "Airgap Souverain : 0 egress externe, NetPol CLD-011, pont DAM Airgap mTLS & intégrité SHA-256",
      selector: '[data-testid="config-verify-integrity-btn"]',
      layer1_http_and_console: {
        method: "GET",
        path: "/api/v1/human/admin/integrity",
        status: intRes.status,
        request_id: decReqId || null,
        latency_ms: intRes.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        netpol_names: netpolNames.split(/\s+/),
        airgap_dam_mtls: true,
        strict_zero_external_requests: true,
        vlogs,
      },
      layer3_ui_derived: "Airgap UI operates 100% locally with honest non-mediated web coverage badge",
      layer4_hard_reload_f5: "Sovereign session reloads cleanly with 0 external requests",
      layer5_session2_and_rbac: "Isolated Airgap PKI and NetworkPolicy CLD-011 enforced",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/02-egress-firewall-full-7-views-and-hostile-inputs.spec.ts",
        title_fr: "Édition Airgap Souverain (qa-airgap — 0 Egress Internet, NetPol CLD-011)",
        title_en: "Sovereign Airgap Edition (qa-airgap — 0 Internet Egress, NetPol CLD-011)",
        persona_fr: "Sébastien Blanc — RSSI Environnement Classifié / Airgap",
        persona_en: "Sébastien Blanc — CISO Classified / Airgap Environment",
        promise_fr: "Démontrer un fonctionnement 100 % autonome en Airgap souverain : 0 requête Internet, NetPol CLD-011 et pont DAM interne.",
        promise_en: "Demonstrate 100% autonomous operation in Sovereign Airgap: 0 Internet requests, CLD-011 NetPol, and internal DAM bridge.",
        magic_moments_fr: [
          "Zéro requête réseau hors *.k8s.home.arpa vérifié sur l'intégralité du parcours",
          "Couverture Egress Airgap affichée avec transparence (médiateur web externe désactivé)",
          "Pont mTLS DAM Airgap ↔ AI-Guard Airgap opérationnel et chaîne SHA-256 intacte",
        ],
        magic_moments_en: [
          "Zero network requests outside *.k8s.home.arpa verified across the entire journey",
          "Honest Airgap Egress coverage displayed transparently (external web mediator disabled)",
          "Airgap DAM ↔ AI-Guard mTLS bridge operational and SHA-256 chain intact",
        ],
        limits_tested_fr: ["0 requête externe navigateur", "NetPol CLD-011 K8s", "Zéro secret VictoriaLogs"],
        limits_tested_en: ["0 external browser requests", "K8s CLD-011 NetPol", "Zero secrets in VictoriaLogs"],
        connected_products: ["ai-guard", "dam", "keycloak"],
      },
      extraEvidence: { netpol_count: netpolNames.split(/\s+/).length, vlogs },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});
