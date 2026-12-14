import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  attachPageWatchdog,
  loginViaOidc,
} from "./helpers/live-stack.ts";

test.describe("14 — Deep Navigation, Technical Drawers, Keyboard Escape/Cmd+K & Build Identity", () => {
  test("exercises technical proof drawers, build identity dialog, supervision tabs, and keyboard navigation cleanly", async ({
    browser,
  }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });

      // 1. Cycle through all 4 Overview time windows cleanly
      for (const win of ["1h", "24h", "7d", "30d"]) {
        const btn = page.getByTestId(`overview-period-${win}`);
        if (await btn.isVisible().catch(() => false)) {
          await btn.click();
          await expect(btn).toBeVisible();
        }
      }

      // 2. Open Technical Proof drawer on Overview and close via Escape
      const techBtn = page.getByRole("button", { name: /Preuve technique|Technical proof/i }).first();
      if (await techBtn.isVisible().catch(() => false)) {
        await techBtn.click();
        await page.waitForTimeout(300);
        await page.keyboard.press("Escape");
      }

      // 3. Open Build Identity pill in footer -> verify version 0.0.1 -> close cleanly
      const buildPill = page.getByRole("button", { name: /ai-guard 0\.0\.1/i }).first();
      await expect(buildPill).toBeVisible({ timeout: 10_000 });
      await buildPill.click();
      await page.waitForTimeout(300);
      await page.keyboard.press("Escape");

      // 4. Open Action Simulator via Overview CTA -> run a dry-run check -> verify simulator-result -> close via Escape
      await page.getByTestId("open-action-simulator").click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
      await page.getByTestId("simulator-run-btn").click();
      await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("action-simulator-modal")).toBeHidden({ timeout: 10_000 });

      // 5. Supervision view: cycle all 3 tabs (Workers, Brokers, Resources) & filter search cleanly
      await page.getByTestId("nav-admin-menu").click();
      await page.getByTestId("nav-admin-supervision").click();
      await expect(page.getByTestId("supervision-view")).toBeVisible({ timeout: 15_000 });
      for (const tabId of [
        "supervision-tab-workers",
        "supervision-tab-brokers",
        "supervision-tab-resources",
      ]) {
        const tab = page.getByTestId(tabId);
        if (await tab.isVisible().catch(() => false)) {
          await tab.click();
          await page.waitForTimeout(200);
        }
      }
      const supSearch = page.getByTestId("supervision-search-input");
      if (await supSearch.isVisible().catch(() => false)) {
        await supSearch.fill("nonexistent-probe-m56");
        await page.waitForTimeout(200);
        await supSearch.fill("");
      }

      // 6. Command Palette keyboard shortcut navigation -> open & Escape cleanly
      await page.getByTestId("header-palette-btn").click();
      await expect(page.getByTestId("command-palette-modal")).toBeVisible({ timeout: 5_000 });
      await expect(page.getByTestId("palette-search-input")).toBeVisible({ timeout: 5_000 });
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("command-palette-modal")).toBeHidden({ timeout: 5_000 });

      await watchdog.assertClean();
    } finally {
      await context.close();
    }
  });
});
