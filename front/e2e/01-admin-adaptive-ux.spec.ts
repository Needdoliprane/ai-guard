import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  LIVE_BASE_URL,
  assertNoHorizontalOverflow,
  attachPageWatchdog,
  loginViaOidc,
  maybeSaveEvidenceScreenshot,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("Admin Adaptive UX 2026 (live stack, zero mocks)", () => {
  test("admin-ai-guard adaptive local_compose nav, health indicator, simulator, Cmd+K, admin dropdown, FR/EN & Dark/Light", async ({
    page,
  }, testInfo) => {
    const watchdog = await attachPageWatchdog(page);

    try {
      // 0. LoginView: verify local-token collapsible toggle & password input stay hidden/clean when unused
      await page.goto(LIVE_BASE_URL, { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 15_000 });
      const localToggle = page.getByTestId("login-local-toggle");
      if (await localToggle.isVisible().catch(() => false)) {
        await localToggle.click();
        await expect(page.getByTestId("login-token-input")).toBeVisible();
        await localToggle.click();
        await expect(page.getByTestId("login-token-input")).toBeHidden();
      }

      const capsPromise = page.waitForResponse(
        (res) => res.url().endsWith("/api/v1/human/capabilities") && res.status() === 200,
      );
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      const capsRes = await capsPromise;
      const capsJson = (await capsRes.json()) as {
        deployment_mode: string;
        caller_role: string;
        features: { kubernetes_enabled: boolean; aifm_mode2_enabled: boolean };
      };
      expect(capsJson.caller_role).toBe("admin");

      // 1. Adaptive navigation check: in local_compose mode, primary bar holds daily tabs + compact Administration dropdown
      await expect(page.getByTestId("nav-overview")).toBeVisible();
      await expect(page.getByTestId("nav-sessions")).toBeVisible();
      await expect(page.getByTestId("nav-approvals")).toBeVisible();
      await expect(page.getByTestId("nav-egress")).toBeVisible();
      await expect(page.getByTestId("nav-journal")).toBeVisible();

      if (capsJson.deployment_mode === "local_compose" && !capsJson.features.kubernetes_enabled) {
        await expect(page.getByTestId("nav-admin-menu")).toBeVisible();
        await expect(page.getByTestId("nav-configuration")).toHaveCount(0);
        await expect(page.getByTestId("nav-memberships")).toHaveCount(0);
        await expect(page.getByTestId("nav-usage")).toHaveCount(0);
      }

      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();
      await assertNoHorizontalOverflow(page);
      await maybeSaveEvidenceScreenshot(page, "01-overview-desktop-light");

      // 1b. Identity switcher -> ContextsView -> explicit server identity refresh -> re-enter administration
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("header-open-contexts").click();
      await expect(page.getByTestId("context-refresh-btn")).toBeVisible();
      const refreshIdentityPromise = page.waitForResponse(
        (res) => res.url().endsWith("/api/v1/human/identity") && res.status() === 200,
      );
      await page.getByTestId("context-refresh-btn").click();
      await refreshIdentityPromise;
      await page.getByTestId("context-enter-administration").click();
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();

      // 1c. Dismiss First-Run Onboarding Guide if displayed on a fresh/empty workspace
      const onboardingDismiss = page.getByTestId("onboarding-dismiss");
      if (await onboardingDismiss.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await onboardingDismiss.click();
        await expect(page.getByTestId("onboarding-guide")).toBeHidden();
      }

      // 2. Real-time Header Health Indicator modal
      await page.getByTestId("header-health-pill").click();
      await expect(page.getByTestId("health-diagnostic-dialog")).toBeVisible();
      await page.getByTestId("health-refresh-btn").click();
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("health-diagnostic-dialog")).toBeHidden();

      // 3. Period filter buttons on Overview
      await page.getByTestId("overview-period-7d").click();
      await expect(page.getByTestId("overview-period-7d")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("overview-period-24h").click();

      // 4. 1-Click Action Simulator (including action-kind Combobox) + Opt-in Safe AI Explain (zero silent auto-apply!)
      await page.getByTestId("open-action-simulator").click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible();

      // Exercise searchable action-kind Combobox before selecting network_connect
      const actionKindCombo = page.getByTestId("simulator-action-kind");
      await expect(actionKindCombo).toBeVisible();
      await actionKindCombo.click();
      const localReadOpt = page.getByTestId("simulator-action-kind-option-local_read");
      if (await localReadOpt.isVisible().catch(() => false)) {
        await localReadOpt.click();
        await actionKindCombo.click();
        await page.getByTestId("simulator-action-kind-option-network_connect").click();
      } else {
        await page.keyboard.press("Escape");
      }

      // Test SSRF target via Combobox custom entry -> real backend POST /api/v1/human/policy/simulate
      const targetCombo = page.getByTestId("simulator-target-combobox");
      if (await targetCombo.isVisible().catch(() => false)) {
        await targetCombo.click();
        await page.getByTestId("simulator-target-combobox-search").fill("169.254.169.254:80");
        await page.getByTestId("simulator-target-combobox-custom").click();
      } else {
        await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
      }

      const simResPromise = page.waitForResponse(
        (res) => res.url().endsWith("/api/v1/human/policy/simulate") && res.status() === 200,
      );
      await page.getByTestId("simulator-run-btn").click();
      const simRes = await simResPromise;
      const simBody = (await simRes.json()) as { dry_run: boolean; verdict: string };
      expect(simBody.dry_run).toBe(true);
      expect(simBody.verdict).toBe("deny");
      await expect(page.getByTestId("simulator-result")).toBeVisible();

      // Click explicit Opt-in Safe AI Explain CTA -> real backend POST /api/v1/human/policy/explain
      const explainPromise = page.waitForResponse(
        (res) => res.url().endsWith("/api/v1/human/policy/explain") && res.status() === 200,
      );
      await page.getByTestId("simulator-ai-explain-btn").click();
      const explainBody = (await (await explainPromise).json()) as {
        auto_applied: boolean;
        source: string;
      };
      expect(explainBody.auto_applied).toBe(false);
      expect(["ai_assistant", "deterministic_analyzer"]).toContain(explainBody.source);
      await expect(page.getByTestId("simulator-ai-result")).toBeVisible();
      await maybeSaveEvidenceScreenshot(page, "02-action-simulator-ai-explain");

      await page.keyboard.press("Escape");
      await expect(page.getByTestId("action-simulator-modal")).toBeHidden();

      // 5. Administration dropdown -> Flotte (Supervision), Utilisateurs, Quotas, Paramètres (with on-demand audit integrity check!)
      const useAdminDropdown = capsJson.deployment_mode === "local_compose" && !capsJson.features.kubernetes_enabled;
      if (useAdminDropdown) {
        await page.getByTestId("nav-admin-menu").click();
        const supItem = page.getByTestId("nav-admin-supervision");
        if (await supItem.isVisible().catch(() => false)) {
          await supItem.click();
          await expect(page.getByTestId("supervision-view")).toBeVisible();
          const workersTab = page.getByTestId("supervision-tab-workers");
          if (await workersTab.isVisible().catch(() => false)) {
            await workersTab.click();
          }
        } else {
          await page.keyboard.press("Escape");
        }
      } else {
        const supTab = page.getByTestId("nav-supervision");
        if (await supTab.isVisible().catch(() => false)) {
          await supTab.click();
          await expect(page.getByTestId("supervision-view")).toBeVisible();
          const workersTab = page.getByTestId("supervision-tab-workers");
          if (await workersTab.isVisible().catch(() => false)) {
            await workersTab.click();
          }
        }
      }

      if (useAdminDropdown) {
        await page.getByTestId("nav-admin-menu").click();
        await page.getByTestId("nav-admin-memberships").click();
      } else {
        await page.getByTestId("nav-memberships").click();
      }
      await expect(page.getByTestId("users-view")).toBeVisible();
      await page.getByTestId("users-search-input").fill("admin");
      await page.getByTestId("users-search-input").fill("");

      if (useAdminDropdown) {
        await page.getByTestId("nav-admin-menu").click();
        await page.getByTestId("nav-admin-usage").click();
      } else {
        await page.getByTestId("nav-usage").click();
      }
      await expect(page.getByTestId("usage-view")).toBeVisible();

      if (useAdminDropdown) {
        await page.getByTestId("nav-admin-menu").click();
        await page.getByTestId("nav-admin-configuration").click();
      } else {
        await page.getByTestId("nav-configuration").click();
      }
      await expect(page.getByTestId("config-view")).toBeVisible();
      const integrityPromise = page.waitForResponse(
        (res) => res.url().endsWith("/api/v1/human/admin/integrity") && res.status() === 200,
      );
      await page.getByTestId("config-verify-integrity-btn").click();
      await integrityPromise;
      await expect(page.getByTestId("config-integrity-result")).toBeVisible();

      // 6. Cmd+K Command Palette + FR/EN toggle + Dark/Light toggle
      await page.getByTestId("header-palette-btn").click();
      await expect(page.getByTestId("command-palette-modal")).toBeVisible();
      await page.getByTestId("palette-search-input").fill("Vue");
      await page.getByTestId("palette-action-nav-overview").click();
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();

      await page.getByTestId("header-lang-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("lang", "en");
      await page.getByTestId("header-theme-toggle").click();
      await maybeSaveEvidenceScreenshot(page, "03-overview-desktop-dark-en");
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("header-lang-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("lang", "fr");

      // 7. Mobile viewport (390x844) zero horizontal overflow + mobile drawer navigation
      await page.setViewportSize({ width: 390, height: 844 });
      await assertNoHorizontalOverflow(page);
      await page.getByTestId("mobile-menu-open").click();
      await expect(page.getByTestId("mobile-nav-drawer")).toBeVisible();
      await maybeSaveEvidenceScreenshot(page, "04-overview-mobile-drawer");
      await page.keyboard.press("Escape");

      await watchdog.assertClean();
      expect(watchdog.api2xxPaths).toContain("/api/v1/human/capabilities");
      expect(watchdog.api2xxPaths).toContain("/api/v1/human/policy/simulate");
      expect(watchdog.api2xxPaths).toContain("/api/v1/human/policy/explain");
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    }
  });
});
