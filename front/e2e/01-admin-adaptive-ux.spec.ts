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
  waitForJsonResponse,
} from "./helpers/live-stack.ts";

test.describe("Admin Adaptive UX 2026 (live stack, zero mocks)", () => {
  test("admin-ai-guard adaptive local_compose nav, health indicator, simulator, Cmd+K, admin dropdown, FR/EN & Dark/Light", async ({
    page,
  }, testInfo) => {
    const watchdog = await attachPageWatchdog(page);

    try {
      // 0. LoginView: verify language/theme toggles and local-token collapsible toggle
      await page.goto(LIVE_BASE_URL, { waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("login-lang-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("lang", "en");
      await page.getByTestId("login-lang-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("lang", "fr");
      await page.getByTestId("login-theme-toggle").click();
      await page.getByTestId("login-theme-toggle").click();
      const localToggle = page.getByTestId("login-local-toggle");
      if (await localToggle.isVisible().catch(() => false)) {
        await localToggle.click();
        await expect(page.getByTestId("login-token-input")).toBeVisible();
        await localToggle.click();
        await expect(page.getByTestId("login-token-input")).toBeHidden();
      }

      const capsJson = await waitForJsonResponse<{
        deployment_mode: string;
        caller_role: string;
        features: { kubernetes_enabled: boolean; aifm_mode2_enabled: boolean };
      }>(page, "/api/v1/human/capabilities", () =>
        loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration"),
      );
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
      await Promise.all([
        page.waitForResponse((res) => res.url().endsWith("/api/v1/human/identity") && res.status() === 200),
        page.getByTestId("context-refresh-btn").click(),
      ]);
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

      // 3. All 4 Overview period buttons (BARB-007: 1h / 24h / 7d / 30d period alignment & zero jargon) + explicit Refresh CTA
      await page.getByTestId("overview-period-1h").click();
      await expect(page.getByTestId("overview-period-1h")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("overview-period-7d").click();
      await expect(page.getByTestId("overview-period-7d")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("overview-period-30d").click();
      await expect(page.getByTestId("overview-period-30d")).toHaveAttribute("aria-pressed", "true");
      // BARB-007: 30d uses complete journal summary while activity/latency cards remain honestly capped at 7d/7j
      await expect(page.locator("main")).toContainText(/·\s*7j/i, { timeout: 10_000 });
      await page.getByTestId("overview-period-24h").click();
      await expect(page.getByTestId("overview-period-24h")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("nav-refresh-btn").click();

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

      const simBody = await waitForJsonResponse<{ dry_run: boolean; verdict: string }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("simulator-run-btn").click(),
      );
      expect(simBody.dry_run).toBe(true);
      expect(simBody.verdict).toBe("deny");
      await expect(page.getByTestId("simulator-result")).toBeVisible();

      // Click explicit Opt-in Safe AI Explain CTA -> real backend POST /api/v1/human/policy/explain
      const explainBody = await waitForJsonResponse<{ auto_applied: boolean; source: string }>(
        page,
        "/api/v1/human/policy/explain",
        () => page.getByTestId("simulator-ai-explain-btn").click(),
      );
      expect(explainBody.auto_applied).toBe(false);
      expect(["ai_assistant", "deterministic_analyzer"]).toContain(explainBody.source);
      await expect(page.getByTestId("simulator-ai-result")).toBeVisible();
      await maybeSaveEvidenceScreenshot(page, "02-action-simulator-ai-explain");

      await page.keyboard.press("Escape");
      await expect(page.getByTestId("action-simulator-modal")).toBeHidden();

      // 5. Administration dropdown -> Flotte (Supervision), Utilisateurs, Quotas, Paramètres (with on-demand audit integrity check!)
      const useAdminDropdown = capsJson.deployment_mode === "local_compose" && !capsJson.features.kubernetes_enabled;
      const exerciseSupervision = async () => {
        await expect(page.getByTestId("supervision-view")).toBeVisible();
        await page.getByTestId("supervision-search-input").fill("worker");
        await page.getByTestId("supervision-search-input").fill("");
        for (const tabId of ["supervision-tab-brokers", "supervision-tab-resources", "supervision-tab-workers"]) {
          const tabBtn = page.getByTestId(tabId);
          if (await tabBtn.isVisible().catch(() => false)) {
            await tabBtn.click();
          }
        }
        const gotoSessions = page.getByTestId("supervision-goto-sessions");
        if (await gotoSessions.isVisible().catch(() => false)) {
          await gotoSessions.click();
          await expect(page.getByTestId("sessions-view")).toBeVisible();
        }
      };
      if (useAdminDropdown) {
        await page.getByTestId("nav-admin-menu").click();
        const supItem = page.getByTestId("nav-admin-supervision");
        if (await supItem.isVisible().catch(() => false)) {
          await supItem.click();
          await exerciseSupervision();
        } else {
          await page.keyboard.press("Escape");
        }
      } else {
        const supTab = page.getByTestId("nav-supervision");
        if (await supTab.isVisible().catch(() => false)) {
          await supTab.click();
          await exerciseSupervision();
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
      await page.getByTestId("users-filter-active").click();
      await expect(page.getByTestId("users-filter-active")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("users-filter-inactive").click();
      await expect(page.getByTestId("users-filter-inactive")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("users-filter-all").click();
      await expect(page.getByTestId("users-filter-all")).toHaveAttribute("aria-pressed", "true");
      const editMemberBtn = page.getByTestId("users-edit-btn").first();
      if (await editMemberBtn.isVisible().catch(() => false)) {
        await editMemberBtn.click();
        await page.keyboard.press("Escape");
      }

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
      await Promise.all([
        page.waitForResponse((res) => res.url().endsWith("/api/v1/human/admin/integrity") && res.status() === 200),
        page.getByTestId("config-verify-integrity-btn").click(),
      ]);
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
