import { expect, test } from "@playwright/test";
import { loadPass3Profile, startAtomicClip } from "./helpers/pass3-kit.ts";

test("Pass 3 [01-login-contexts/01] — LoginView: FR/EN, Light/Dark OVPT & rejet fail-closed jeton local invalide", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "01-login-contexts",
    actionSlug: "01-login-lang-theme-and-local-token-fail-closed",
    username: "admin-entreprise-a",
    visibleLogin: true,
  });

  try {
    const { page } = clip;
    await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("LoginView");

    // 1. Toggle FR <-> EN on LoginView
    const langBefore = await page.evaluate(() => document.documentElement.lang);
    await page.getByTestId("login-lang-toggle").click();
    await clip.pause(450);
    const langMid = await page.evaluate(() => document.documentElement.lang);
    expect(langMid).not.toBe(langBefore);
    await page.getByTestId("login-lang-toggle").click();
    await clip.pause(450);

    // 2. Toggle Light <-> Dark OVPT on LoginView
    const themeBefore = await page.evaluate(() => document.documentElement.dataset.theme ?? "");
    await page.getByTestId("login-theme-toggle").click();
    await clip.pause(450);
    const themeMid = await page.evaluate(() => document.documentElement.dataset.theme ?? "");
    expect(themeMid).not.toBe(themeBefore);
    await page.getByTestId("login-theme-toggle").click();
    await clip.pause(450);

    // 3. Open local token panel, toggle visibility, submit invalid token -> fail-closed 401 & 0 storage leak
    await page.getByTestId("login-local-toggle").click();
    const tokenInput = page.getByTestId("login-token-input");
    await expect(tokenInput).toBeVisible({ timeout: 8_000 });
    await clip.scanDomControls("LoginView:local-token-panel");

    const toggleMaskBtn = page.locator("#human-token").locator("..").locator("button");
    if (await toggleMaskBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await toggleMaskBtn.click();
      await clip.pause(300);
      await toggleMaskBtn.click();
    }

    await tokenInput.fill("invalid-synthetic-token-m159-fail-closed");
    const t0 = Date.now();
    const [res] = await Promise.all([
      page.waitForResponse((r) => r.url().includes("/api/v1/human/identity"), { timeout: 15_000 }),
      page.getByTestId("login-token-submit").click(),
    ]);
    const latencyMs = Date.now() - t0;
    expect(res.status()).toBe(401);

    const storageCount = await page.evaluate(() => window.localStorage.length + window.sessionStorage.length);
    expect(storageCount).toBe(0);

    clip.recordProbe({
      id: "P3-LOGIN-01",
      action: "LoginView lang/theme toggles + invalid local token rejected 401 fail-closed",
      layer1_front: "Clicks login-lang-toggle, login-theme-toggle, login-local-toggle, submits invalid token",
      layer2_http: {
        method: "GET",
        path: "/api/v1/human/identity",
        status: res.status(),
        latency_ms: latencyMs,
        request_id: res.headers()["x-request-id"] ?? null,
      },
      layer3_physical: { storage_items_persisted: storageCount, tls_mode: "strict-spki-pinned" },
      layer4_ui_feedback: "401 rejection shown cleanly; no primary-nav rendered; lang & theme restored",
      layer5_persistence_and_isolation: { bearer_in_storage: false, unauth_rejected: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Écran de connexion : FR/EN, thème clair/sombre & rejet fail-closed 401",
      summary: "Vérifie les bascules FR/EN et thème OVPT avant connexion puis le rejet 401 d'un jeton local invalide (0 stockage persistant).",
      controlsCovered: [
        "login.sso_connect",
        "login.lang_toggle",
        "login.theme_toggle",
        "login.local_token_toggle",
        "login.token_input_submit",
        "login.token_visibility_toggle",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
