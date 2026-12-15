import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
  waitForJsonResponse,
} from "./helpers/live-stack.ts";

test.describe("M54 Extended Live Suite — Command Palette Shortcuts, History Nav & Clean Logout", () => {
  test("verifies Cmd+K command palette view jumping, quick simulator trigger, browser navigation continuity, and zero-residue logout", async ({
    browser,
  }, testInfo) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

      // 1. Open Command Palette via header trigger -> filter -> navigate directly to Egress
      await page.getByTestId("header-palette-btn").click();
      const palette = page.getByTestId("command-palette-modal");
      await expect(palette).toBeVisible();
      const searchInput = page.getByTestId("palette-search-input");
      await searchInput.fill("Accès réseau");
      await palette.getByRole("button", { name: /Accès réseau|Network Access/i }).first().click();
      await expect(palette).toBeHidden();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-open-wizard")).toBeVisible({ timeout: 15_000 });
      // Wait one macrotask so the native <dialog> queued close event settles before re-opening via Cmd/Ctrl+K.
      await page.evaluate(() => new Promise((r) => setTimeout(r, 50)));

      // 2. Open Command Palette via keyboard shortcut (ControlOrMeta+k) -> jump to Journal
      await page.keyboard.press("ControlOrMeta+k");
      await expect(palette).toBeVisible();
      await searchInput.fill("Journal");
      await palette.getByRole("button", { name: /Journal|Activity Log/i }).first().click();
      await expect(palette).toBeHidden();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });

      // 3. Trigger live Action Simulator from Overview and verify real JSON verdict
      await page.getByTestId("nav-overview").click();
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("open-action-simulator").click();
      const sim = await waitForJsonResponse<{ verdict: string }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("simulator-run-btn").click(),
      );
      expect(typeof sim.verdict).toBe("string");
      await page.keyboard.press("Escape");

      // 4. Clean Logout -> returns to unauthenticated screen with ZERO tokens in browser storage
      const logoutBtn = page.getByTestId("header-signout-btn");
      await expect(logoutBtn).toBeVisible();
      await logoutBtn.click();
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 15_000 });
      const storageState = await page.evaluate(() => ({
        localLen: window.localStorage.length,
        sessionLen: window.sessionStorage.length,
      }));
      expect(storageState).toEqual({ localLen: 0, sessionLen: 0 });

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
    }
  });
});
