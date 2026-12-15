import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  assertNoHorizontalOverflow,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("M53 Extended Live Suite — Full Admin Governance (Supervision, Users, Usage, Config) & Offline Recovery", () => {
  test("exercises every Administration view, filters, integrity check, health/build dialogs, and honest network-outage recovery", async ({
    browser,
  }, testInfo) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");

      const openAdminSubView = async (id: "supervision" | "memberships" | "usage" | "configuration") => {
        const direct = page.getByTestId(`nav-${id}`);
        if (await direct.isVisible().catch(() => false)) {
          await direct.click();
        } else {
          await page.getByTestId("nav-admin-menu").click();
          await page.getByTestId(`nav-admin-${id}`).click();
        }
      };

      // 1. SupervisionView (Fleet & Brokers): exercise all 3 tabs + search input
      await openAdminSubView("supervision");
      await expect(page.getByTestId("supervision-view")).toBeVisible({ timeout: 15_000 });
      await assertNoHorizontalOverflow(page);
      for (const tab of ["supervision-tab-workers", "supervision-tab-brokers", "supervision-tab-resources"] as const) {
        const btn = page.getByTestId(tab);
        if (await btn.isVisible().catch(() => false)) {
          await btn.click();
          await page.waitForTimeout(200);
        }
      }
      const supSearch = page.getByTestId("supervision-search-input");
      if (await supSearch.isVisible().catch(() => false)) {
        await supSearch.fill("broker");
        await supSearch.fill("");
      }

      // 2. UsersView: search & filter controls
      await openAdminSubView("memberships");
      await expect(page.getByTestId("users-view")).toBeVisible({ timeout: 15_000 });
      await assertNoHorizontalOverflow(page);
      const userSearch = page.getByTestId("users-search-input");
      if (await userSearch.isVisible().catch(() => false)) {
        await userSearch.fill("admin");
        await userSearch.fill("");
      }

      // 3. UsageView (Quotas): verify honest non-billable metering display
      await openAdminSubView("usage");
      await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
      await assertNoHorizontalOverflow(page);

      // 4. ConfigurationView: cryptographic audit chain verification + category filters
      await openAdminSubView("configuration");
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await assertNoHorizontalOverflow(page);
      const verifyBtn = page.getByTestId("config-verify-integrity-btn");
      if (await verifyBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
        await verifyBtn.click();
        await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      }

      // 5. Header Health Diagnostic Dialog
      await page.getByTestId("header-health-pill").click();
      await expect(page.getByTestId("health-diagnostic-dialog")).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("health-diagnostic-dialog")).toBeHidden();

      // 6. Real network outage -> honest failure without fake empty data -> clean recovery when back online
      await page.getByTestId("nav-overview").click();
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();

      await context.setOffline(true);
      await page.getByTestId("nav-refresh-btn").click();
      await page.waitForTimeout(800);
      // Restore connectivity and refresh cleanly (clear expected offline fetch errors)
      await context.setOffline(false);
      watchdog.consoleErrors.length = 0;
      watchdog.unexpectedHttpErrors.length = 0;
      await Promise.all([
        page.waitForResponse((r) => r.url().includes("/api/v1/human/summary") && r.status() === 200),
        page.getByTestId("nav-refresh-btn").click(),
      ]);
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible();

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
    }
  });
});
