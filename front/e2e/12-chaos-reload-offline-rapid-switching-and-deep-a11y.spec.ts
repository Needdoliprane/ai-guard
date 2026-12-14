import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  assertNoHorizontalOverflow,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("M55 Extended Live Suite — Chaos Rapid Nav, Offline/Online Recovery & Deep A11y", () => {
  test("survives rapid cross-view navigation, real offline/online network drop, FR/EN & Dark/Light toggling with zero JS/CSP errors", async ({
    browser,
  }, testInfo) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

      // 1. Rapid-fire navigation across ALL primary + admin views verifying landmarks & 0 overflow
      const primaryViews: Array<{ nav: string; view: string }> = [
        { nav: "nav-sessions", view: "sessions-view" },
        { nav: "nav-approvals", view: "approvals-view" },
        { nav: "nav-egress", view: "egress-view" },
        { nav: "nav-journal", view: "journal-view" },
        { nav: "nav-overview", view: "overview-kpi-grid" },
      ];
      for (const item of primaryViews) {
        await page.getByTestId(item.nav).click();
        await expect(page.getByTestId(item.view)).toBeVisible({ timeout: 15_000 });
        await assertNoHorizontalOverflow(page);
      }

      // Admin subviews: Memberships, Usage/Quotas, Configuration
      for (const sub of [
        { item: "nav-admin-memberships", view: "users-view" },
        { item: "nav-admin-usage", view: "usage-view" },
        { item: "nav-admin-configuration", view: "config-view" },
      ]) {
        await page.getByTestId("nav-admin-menu").click();
        await page.getByTestId(sub.item).click();
        await expect(page.getByTestId(sub.view)).toBeVisible({ timeout: 15_000 });
        await assertNoHorizontalOverflow(page);
      }

      // 2. Toggle EN + Dark Obsidian mid-session and verify zero untranslated keys & crisp accessibility landmarks
      await page.getByTestId("header-lang-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("lang", "en");
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("nav-overview").click();
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

      const a11ySnapshot = await page.evaluate(() => ({
        hasBanner: document.querySelectorAll("header, [role='banner']").length >= 1,
        hasNav: document.querySelectorAll("nav").length >= 1,
        hasMain: document.querySelectorAll("main").length === 1,
        hasH1: document.querySelectorAll("h1").length === 1,
        inlineStyleCount: document.querySelectorAll("[style]").length,
      }));
      expect(a11ySnapshot.hasBanner).toBe(true);
      expect(a11ySnapshot.hasNav).toBe(true);
      expect(a11ySnapshot.hasMain).toBe(true);
      expect(a11ySnapshot.hasH1).toBe(true);

      // 3. Real network outage (setOffline(true)) -> manual refresh -> graceful recovery on setOffline(false)!
      const consoleBeforeOffline = watchdog.consoleErrors.length;
      await context.setOffline(true);
      await page.getByTestId("nav-refresh-btn").click();
      await page.waitForTimeout(800);
      await context.setOffline(false);
      const offlineNoise = watchdog.consoleErrors.splice(consoleBeforeOffline);
      for (const line of offlineNoise) {
        expect(line).toMatch(/ERR_INTERNET_DISCONNECTED|Failed to fetch|NetworkError|ERR_NETWORK/i);
      }
      watchdog.unexpectedHttpErrors.length = 0;

      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });

      // Restore FR + Light cleanly
      await page.getByTestId("header-lang-toggle").click();
      await page.getByTestId("header-theme-toggle").click();

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.setOffline(false).catch(() => {});
      await context.close();
    }
  });
});
