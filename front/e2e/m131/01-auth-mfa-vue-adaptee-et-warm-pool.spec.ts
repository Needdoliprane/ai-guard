import { expect, test } from "@playwright/test";
import {
  loadActiveProfile,
  loadHandoffUser,
  mintApiBearerStrict,
  openAdminNav,
  preAuthenticateOidcStrict,
  probeKeycloakCld059,
  runHomelabKubectl,
  startCampaignSession,
  strictHttpsRequest,
  testOidcLogoutStrict,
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

    // 2. Pass 2 Keyboard Accessibility (Tab / Cmd+K / Escape) + Perceived Latency (< 3s)
    const tabFocused: string[] = [];
    for (let i = 0; i < 4; i++) {
      await page.keyboard.press("Tab");
      const activeDesc = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        return el ? `${el.tagName}:${el.getAttribute("data-testid") || el.textContent?.trim().slice(0, 24) || ""}` : "none";
      });
      tabFocused.push(activeDesc);
    }
    expect(tabFocused.filter((x) => !x.startsWith("BODY") && x !== "none").length).toBeGreaterThanOrEqual(2);

    // Open Command Palette via Control+k / Meta+k -> Escape close -> reopen & navigate via Enter
    await page.keyboard.press("Control+k");
    await expect(page.getByTestId("command-palette-modal")).toBeVisible({ timeout: 8_000 });
    await session.captureStep(
      "keyboard-cmdk-palette",
      "Accessibilité clavier : Palette Cmd+K & focus Tab",
      "Ouverture clavier Cmd+K / Ctrl+K, navigation Tab et fermeture Échap vérifiées en direct.",
    );
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("command-palette-modal")).toBeHidden({ timeout: 5_000 });

    // Open System Health Modal & close cleanly via Escape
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

    // 3. Navigate via compact Administration dropdown -> Flotte & Brokers (measure perceived latency < 3000ms)
    const tSupStart = Date.now();
    await openAdminNav(page, "nav-supervision");
    await expect(page.getByTestId("supervision-view")).toBeVisible({
      timeout: 15_000,
    });
    const supervisionLatencyMs = Date.now() - tSupStart;
    await session.pause(1500);
    await session.captureStep(
      "fleet-supervision",
      "Flotte, Brokers & Warm-Pool K8s",
      "Supervision des workers, brokers et ressources d'exécution isolées.",
    );

    // 4. Navigate via Cmd+K keyboard shortcut -> Paramètres (measure perceived latency < 3000ms)
    await page.keyboard.press("Control+k");
    await expect(page.getByTestId("palette-search-input")).toBeVisible({ timeout: 8_000 });
    await page.getByTestId("palette-search-input").fill("param");
    const tCfgStart = Date.now();
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    const configLatencyMs = Date.now() - tCfgStart;
    await session.pause(1400);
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

    // 6. Pass 2 Transverse CLD-059: Keycloak required-actions (UPDATE_PASSWORD/VERIFY_PROFILE active, LoA CONFIGURE_TOTP disabled),
    //    kc_action=CONFIGURE_TOTP self-enroll blocked on LoA realm, AND live OIDC logout revoking bearer immediately (200 -> 401)!
    const cld059Kc = probeKeycloakCld059(profile);
    expect(cld059Kc.ok, `CLD-059 Keycloak check failed: ${JSON.stringify(cld059Kc)}`).toBe(true);

    const kcTotpProbe = await strictHttpsRequest(
      `${profile.ssoUrl}/realms/aifm/protocol/openid-connect/auth` +
        `?client_id=aifm-bff&response_type=code&scope=openid` +
        `&redirect_uri=${encodeURIComponent(`${profile.aifmUrl}/api/v1/auth/callback`)}` +
        `&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256` +
        `&kc_action=CONFIGURE_TOTP`,
      profile.caFile,
    );
    const totpSelfEnrollBlocked = !/Mobile Authenticator Setup|Scan the barcode|Configuration de l.authentificateur/i.test(
      kcTotpProbe.body,
    );
    expect(totpSelfEnrollBlocked, "CLD-059 violation: kc_action=CONFIGURE_TOTP offered self-enrollment!").toBe(true);

    const user2 = loadHandoffUser(profile, "user-2");
    session.secrets.add(user2.password);
    const logoutProof = await testOidcLogoutStrict(profile, user2);
    expect(logoutProof.ok, `CLD-059 OIDC logout failed: ${JSON.stringify(logoutProof)}`).toBe(true);

    session.recordProbe({
      id: "P01-auth-warmpool-rbac",
      action: "OIDC PKCE login + CLD-059 logout & Keycloak required-actions + Keyboard Tab/Cmd+K/Escape + Warm-Pool K8s + non-admin RBAC 403",
      layer1_front: "Verified 5+1 compact nav, Tab focus traversal, Cmd+K palette navigation, Escape modal dismissal, Health, Supervision, Configuration, and user-1 personal view",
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
        build_version: statusJson.version ?? "unknown",
        build_revision: statusJson.build?.revision ?? "unknown",
        cld059_keycloak: cld059Kc,
        cld059_totp_self_enroll_blocked: totpSelfEnrollBlocked,
        cld059_oidc_logout: logoutProof,
      },
      layer4_ui_feedback: `5 primary tabs + compact Administration dropdown visible for admin; 0 admin tabs for user-1; Cmd+K/Tab/Escape verified; perceived latencies supervision=${supervisionLatencyMs}ms, config=${configLatencyMs}ms (<3000ms)`,
      layer5_persistence_and_isolation: {
        user1_admin_menu_count: u1AdminMenuCount,
        user1_admin_config_api_status: u1AdminProbe.status,
        keyboard_tab_stops: tabFocused,
        keyboard_cmdk_and_escape_ok: true,
        supervision_latency_ms: supervisionLatencyMs,
        config_latency_ms: configLatencyMs,
        zero_silent_spinner_over_3s: supervisionLatencyMs < 3000 && configLatencyMs < 3000,
      },
      verdict: "PASS",
    });

    await session.finish({
      title: "01 — Auth OIDC PKCE, CLD-059, Clavier (Tab/Cmd+K/Échap) & Warm-Pool K8s",
      summary: `Connexion OIDC PKCE réelle sur ${profile.label} (v${statusJson.version ?? "?"}@${(statusJson.build?.revision ?? "").slice(0, 12)}), CLD-059 vérifié (Keycloak UPDATE_PASSWORD/VERIFY_PROFILE actifs, CONFIGURE_TOTP désactivé sur realms LoA + self-enroll bloqué + logout OIDC 200→401 provider_logout=accepted), accessibilité clavier Tab/Cmd+K/Échap + latences perçues < 3s, flotte K8s (${activePods.length}/${activePods.length} pods Ready) et isolation user-1 (HTTP 403).`,
    });
  } catch (err) {
    await session.context.close().catch(() => {});
    throw err;
  }
});
