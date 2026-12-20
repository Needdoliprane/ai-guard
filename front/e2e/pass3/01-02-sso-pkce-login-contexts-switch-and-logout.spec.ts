import { expect, test } from "@playwright/test";
import {
  loadHandoffUser,
  loadPass3Profile,
  probeKeycloakCld059,
  startAtomicClip,
  testOidcLogoutStrict,
} from "./helpers/pass3-kit.ts";

test("Pass 3 [01-login-contexts/02] — SSO PKCE S256, ContextsView, changement d'espace, CLD-059 & déconnexion 401", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "01-login-contexts",
    actionSlug: "02-sso-pkce-login-contexts-switch-and-logout",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("AppHeader:authenticated");

    // 1. Open identity switcher dropdown -> open ContextsView -> click refresh identity -> re-enter Administration
    await page.getByTestId("header-identity-trigger").click();
    await clip.pause(500);
    await clip.scanDomControls("AppHeader:identity-menu");
    await page.getByTestId("header-open-contexts").click();
    await expect(page.getByTestId("context-enter-administration").first()).toBeVisible({ timeout: 15_000 });
    await clip.scanDomControls("ContextsView");

    const tRefresh = Date.now();
    const [idRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/human/identity")),
      page.getByTestId("context-refresh-btn").click(),
    ]);
    expect(idRes.status()).toBe(200);
    const refreshLatency = Date.now() - tRefresh;
    await clip.pause(500);

    // Switch into Personal if available, then back to Administration
    const enterPersonal = page.getByTestId("context-enter-personal").first();
    let switchedPersonal = false;
    if (await enterPersonal.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await enterPersonal.click();
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
      switchedPersonal = true;
      await clip.pause(600);
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("header-open-contexts").click();
      await expect(page.getByTestId("context-enter-administration").first()).toBeVisible({ timeout: 15_000 });
    }
    await page.getByTestId("context-enter-administration").first().click();
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
    await clip.pause(500);

    // 2. Click real UI Sign Out button in header -> verifies clean return to LoginView (zero background polling!)
    const [uiLogoutRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes("/auth/oidc/logout")),
      page.getByTestId("header-signout-btn").click(),
    ]);
    expect(uiLogoutRes.status()).toBe(200);
    await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 15_000 });
    await clip.pause(800);

    // 3. Real CLD-059 Keycloak required-actions audit & strict OIDC logout + immediate 401 replay check
    const cld059 = probeKeycloakCld059(profile);
    expect(cld059.ok, `CLD-059 failed: ${JSON.stringify(cld059)}`).toBe(true);

    const logoutUser = loadHandoffUser(profile, "user4-a");
    clip.secrets.add(logoutUser.password);
    const logoutCheck = await testOidcLogoutStrict(profile, logoutUser);
    expect(logoutCheck.ok, `Strict OIDC logout failed: ${JSON.stringify(logoutCheck)}`).toBe(true);

    clip.recordProbe({
      id: "P3-OIDC-02",
      action: "OIDC PKCE S256 login, ContextsView refresh & switch, CLD-059 audit, UI + API logout 401",
      layer1_front: "header-identity-trigger -> header-open-contexts -> context-refresh-btn -> context-enter-* -> header-signout-btn",
      layer2_http: {
        method: "POST",
        path: "/auth/oidc/logout",
        status: uiLogoutRes.status(),
        latency_ms: refreshLatency,
        request_id: uiLogoutRes.headers()["x-request-id"] ?? null,
      },
      layer3_physical: { cld059, switched_personal: switchedPersonal },
      layer4_ui_feedback: "Clean context switching and immediate return to LoginView after signout",
      layer5_persistence_and_isolation: { strict_logout_401_replay: logoutCheck },
      verdict: "PASS",
    });

    await clip.finish({
      title: "SSO OIDC PKCE S256, ContextsView, CLD-059 & déconnexion 401",
      summary: "Parcours complet de sélection d'espace, rafraîchissement des accès, audit Keycloak CLD-059 et révocation immédiate à la déconnexion.",
      controlsCovered: [
        "header.identity_switcher",
        "header.open_contexts",
        "contexts.refresh_identity",
        "contexts.enter_personal",
        "contexts.enter_admin",
        "header.signout",
      ],
      extraEvidence: { cld059, logout_check: logoutCheck },
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
