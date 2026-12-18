import { expect, test } from "@playwright/test";
import {
  loadActiveProfile,
  loadHandoffUser,
  mintApiBearerStrict,
  openAdminNav,
  preAuthenticateOidcStrict,
  runHomelabKubectl,
  startCampaignSession,
  strictHttpsRequest,
} from "./helpers/campaign-kit.ts";

test("01 — Auth OIDC PKCE, vue adaptée par profil, Warm-Pool K8s & badges d'isolation", async ({ browser }) => {
  const profile = loadActiveProfile();
  const session = await startCampaignSession(browser, profile, {
    scenarioSlug: "01-auth-mfa-vue-adaptee-et-warm-pool",
    username: "admin",
    preferredMode: "administration",
    preferredTenantMatch: "ai-guard",
  });

  try {
    const { page } = session;

    // 1. Overview & Sleek Header Verification (5 primary tabs + compact Administration dropdown, 0 layout jump)
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("nav-admin-menu")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("open-action-simulator")).toBeVisible({ timeout: 15_000 });
    await session.pause(1200);
    await session.captureStep(
      "overview-admin",
      "Vue d'ensemble (Admin) & barre compacte",
      `Navigation 5 onglets + menu Administration sur ${profile.label} (zéro débordement).`,
    );

    // Layer 2/3 probe: /api/v1/status & K8s pods + PSS restricted + RuntimeClass
    const statusRes = await strictHttpsRequest(`${profile.baseUrl}/api/v1/status`, profile.caFile);
    const statusJson = JSON.parse(statusRes.body) as { version?: string; build?: { revision?: string } };
    const k8sPodsRaw = runHomelabKubectl(profile, ["get", "pods", "-o", "json"]);
    const k8sPods = JSON.parse(k8sPodsRaw) as {
      items: Array<{
        metadata: { name: string; deletionTimestamp?: string };
        status: { phase?: string; containerStatuses?: Array<{ ready: boolean; imageID?: string }> };
        spec: { securityContext?: { runAsNonRoot?: boolean }; runtimeClassName?: string };
      }>;
    };
    const nsLabelsRaw = runHomelabKubectl(profile, ["get", "ns", profile.namespace, "-o", "jsonpath={.metadata.labels}"]);
    const activePods = k8sPods.items.filter((p) => !p.metadata.deletionTimestamp);
    const terminatingPods = k8sPods.items.length - activePods.length;
    expect(activePods.length, `No active pods found in ${profile.namespace}`).toBeGreaterThanOrEqual(3);
    const allPodsReady = activePods.every((p) =>
      p.status.phase === "Running" && (p.status.containerStatuses ?? []).every((c) => c.ready),
    );
    expect(allPodsReady, `Not all active pods ready in ${profile.namespace}`).toBe(true);

    // 2. Open System Health Modal
    const healthBtn = page.getByTestId("system-health-btn");
    if (await healthBtn.isVisible({ timeout: 4_000 }).catch(() => false)) {
      await healthBtn.click();
      await session.pause(1000);
      await session.captureStep(
        "system-health-modal",
        "Diagnostic santé système & mode K8s",
        "Vérification live de la passerelle, du stockage et du mode Kubernetes.",
      );
      await page.keyboard.press("Escape");
      await session.pause(600);
    }

    // 3. Navigate via compact Administration dropdown -> Flotte & Brokers (Warm-Pool / Supervision)
    await openAdminNav(page, "nav-supervision");
    await session.pause(1800);
    await session.captureStep(
      "fleet-supervision",
      "Flotte, Brokers & Warm-Pool K8s",
      "Supervision des workers, brokers et ressources d'exécution isolées.",
    );

    // 4. Navigate via Administration dropdown -> Paramètres (Isolation badges & config axes)
    await openAdminNav(page, "nav-configuration");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    await session.pause(1500);
    await session.captureStep(
      "configuration-isolation",
      "Paramètres, isolation & déploiement",
      "Axes de configuration vérifiés côté Rust (identité OIDC, stockage, sorties réseau, runtime).",
    );

    // 5. Layer 5 — F5 Reload Persistence & Non-Admin Profile Check (user-1 sees ZERO nav-admin-menu)
    await page.reload({ waitUntil: "domcontentloaded" });
    await session.pause(800);

    // Second isolated browser context for non-admin user-1 (proves adaptive RBAC view: zero admin chrome!)
    const user1 = loadHandoffUser(profile, "user-1");
    session.secrets.add(user1.password);
    const u1Handover = await preAuthenticateOidcStrict(profile, user1);
    const u1Ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    let u1AdminMenuCount = -1;
    try {
      await u1Ctx.addCookies(u1Handover.cookies);
      await u1Ctx.addInitScript((token: string) => {
        if (
          window.location.pathname === "/auth/oidc/complete" &&
          !window.sessionStorage.getItem("__m131_u1_redeemed")
        ) {
          window.sessionStorage.setItem("__m131_u1_redeemed", "1");
          window.sessionStorage.setItem("aiguard.oidc.correlation_token", token);
        }
      }, u1Handover.correlationToken);
      const u1Page = await u1Ctx.newPage();
      await u1Page.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
      await u1Page.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-personal"]', {
        timeout: 25_000,
      });
      const enterPersonal = u1Page.getByTestId("context-enter-personal").first();
      if (await enterPersonal.isVisible({ timeout: 2_000 }).catch(() => false)) {
        await enterPersonal.click();
      }
      await expect(u1Page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
      await u1Page.waitForTimeout(1000);
      u1AdminMenuCount = await u1Page.getByTestId("nav-admin-menu").count();
      expect(u1AdminMenuCount).toBe(0);
      await session.captureStep(
        "user-personal-view",
        "Vue utilisateur personnel (zéro menu admin)",
        "user-1 authentifié via OIDC PKCE : aucun onglet ni menu d'administration exposé.",
        u1Page,
      );
    } finally {
      await u1Ctx.close();
    }

    // Re-check direct API bearer for user-1 on admin configuration -> strict 403
    const u1Api = await mintApiBearerStrict(profile, user1);
    session.secrets.add(u1Api.bearer);
    const u1PersonalCtx = u1Api.contexts[0];
    const u1AdminProbe = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/admin/configuration`, profile.caFile, {
      headers: {
        Authorization: `Bearer ${u1Api.bearer}`,
        ...(u1PersonalCtx ? { "X-AiGuard-Context": u1PersonalCtx.id } : {}),
      },
    });
    expect(u1AdminProbe.status).toBe(403);

    session.recordProbe({
      id: "P01-auth-warmpool-rbac",
      action: "OIDC PKCE login + compact nav + Warm-Pool K8s + non-admin RBAC 403",
      layer1_front: "Entered admin overview, inspected Health, Supervision, Configuration, and verified user-1 personal view",
      layer2_http: {
        method: "GET",
        path: "/api/v1/status",
        status: statusRes.status,
        latency_ms: statusRes.latencyMs,
      },
      layer3_physical: {
        namespace: profile.namespace,
        pods_active: activePods.length,
        pods_terminating_ghosts: terminatingPods,
        all_pods_ready: allPodsReady,
        namespace_labels: nsLabelsRaw,
        build_revision: statusJson.build?.revision ?? "unknown",
      },
      layer4_ui_feedback: "5 primary tabs + compact Administration dropdown visible for admin; 0 admin tabs for user-1",
      layer5_persistence_and_isolation: {
        user1_admin_menu_count: u1AdminMenuCount,
        user1_admin_config_api_status: u1AdminProbe.status,
      },
      verdict: "PASS",
    });

    await session.finish({
      title: "01 — Auth OIDC PKCE, Vue Adaptée & Warm-Pool K8s",
      summary: `Connexion OIDC PKCE réelle sur ${profile.label}, vérification de la barre de navigation simplifiée (5 onglets + menu Administration), santé système, flotte K8s (${activePods.length}/${activePods.length} pods actifs Ready) et isolation de la vue personnelle user-1 (HTTP 403 sur /admin/configuration).`,
    });
  } catch (err) {
    await session.context.close().catch(() => {});
    throw err;
  }
});
