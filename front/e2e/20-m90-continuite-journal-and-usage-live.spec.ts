import { expect, test } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  ADMIN_PASS,
  ADMIN_USER,
  LIVE_BASE_URL,
  STANDARD_PASS,
  STANDARD_USER,
  assertNoHorizontalOverflow,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("M90 Live E2E — Continuité OVPT (CONT-013..035) Journal, Allocations, Keyboard & Recovery", () => {
  test("verifies CONT-013..035 unit suite, live Journal counts/breakdown/export/keyboard/charts/offline recovery, Usage empty/offline timestamps, history navigation & 2nd session", async ({
    browser,
  }, testInfo) => {
    const screenDir = process.env.M90_SCREEN_DIR || "";
    if (screenDir) mkdirSync(screenDir, { recursive: true });
    const snap = async (page: import("@playwright/test").Page, name: string) => {
      if (screenDir) await page.screenshot({ path: join(screenDir, name), fullPage: true });
    };

    // 1. Deterministic 14-file CONT-013..035 + RES-011/012 suite (zero skip, covers >1,000-row sliding window
    //    1101 -> 1 with live stream paused & Return to newest, blank errors, empty-page read timestamps,
    //    absent workspace filter All recovery, stale older-page discard, partial failure & refreshSignal guards).
    const unitRun = spawnSync(
      "node",
      [
        "--test",
        "tests/journal-filter.test.mjs",
        "tests/journal-older.test.mjs",
        "tests/journal-read.test.mjs",
        "tests/journal-breakdown.test.mjs",
        "tests/journal-selection.test.mjs",
        "tests/journal-headings.test.mjs",
        "tests/journal-window.test.mjs",
        "tests/usage-notice.test.mjs",
        "tests/usage-timestamps.test.mjs",
        "tests/usage-parallel.test.mjs",
        "tests/usage-pagination.test.mjs",
        "tests/usage-refresh-resilience.test.mjs",
        "tests/usage-refresh.test.mjs",
        "tests/usage-navigation.test.mjs",
      ],
      { cwd: process.cwd(), encoding: "utf8", timeout: 60_000 },
    );
    expect(unitRun.status, `CONT-013..035 unit tests failed:\n${unitRun.stdout}\n${unitRun.stderr}`).toBe(0);

    const adminCtx = await browser.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
    const page = await adminCtx.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      // 2. Live Administration session against real gateway + dashboard
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");

      const openJournal = async () => {
        await page.getByTestId("nav-journal").click();
        await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
        await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      };

      const openUsage = async () => {
        const direct = page.getByTestId("nav-usage");
        if (await direct.isVisible().catch(() => false)) {
          await direct.click();
        } else {
          await page.getByTestId("nav-admin-menu").click();
          await page.getByTestId("nav-admin-usage").click();
        }
        await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
        await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      };

      await openJournal();
      await snap(page, "01-journal-desktop-fr-light.png");

      // 3. CONT-013 / CONT-015 / CONT-025: focus landmarks, shown/loaded count, 25-row breakdown
      const journalRegion = page.getByTestId("journal-view");
      await expect(journalRegion).toHaveAttribute("role", "region");
      await expect(journalRegion).toHaveAttribute("tabindex", "-1");

      const shownCount = page.getByTestId("journal-shown-count");
      await expect(shownCount).toBeVisible();
      await expect(shownCount).toHaveAttribute("tabindex", "-1");
      const countText = (await shownCount.textContent()) ?? "";
      const m = countText.match(/(\d+)\s*\/\s*(\d+)/);
      expect(m, `unexpected journal-shown-count text: ${countText}`).not.toBeNull();
      const initialShown = Number(m![1]);
      const initialLoaded = Number(m![2]);
      expect(initialShown).toBe(initialLoaded);

      if (initialLoaded > 0) {
        let sum = 0;
        for (const k of ["allow", "deny", "review", "none"]) {
          const val = Number(((await page.getByTestId(`journal-count-${k}`).textContent()) ?? "0").trim());
          expect(Number.isFinite(val)).toBe(true);
          sum += val;
        }
        expect(sum).toBe(Math.min(25, initialLoaded));
      }

      // Check FR workspace caption uses "Espace :" (CONT-027) when bar is visible
      const wsBar = page.getByTestId("journal-workspace-filter-bar");
      if (await wsBar.isVisible().catch(() => false)) {
        await expect(wsBar).toContainText("Espace :");
      }

      // 4. Keyboard path (Tab / Enter / focusability without HTML disabled) + empty local filter (CONT-013)
      const allowFilter = page.getByTestId("journal-filter-allow");
      await allowFilter.focus();
      await page.keyboard.press("Enter");
      await expect(allowFilter).toHaveAttribute("aria-pressed", "true");
      await page.keyboard.press("Tab");
      const allFilter = page.getByTestId("journal-filter-all");
      await allFilter.focus();
      await page.keyboard.press("Enter");
      await expect(allFilter).toHaveAttribute("aria-pressed", "true");

      const searchInput = page.getByTestId("journal-search-input");
      await searchInput.fill("zzz-no-match-m90-continuite");
      await expect(shownCount).toContainText(`0 / ${initialLoaded}`);
      await expect(page.getByTestId("journal-export-menu")).toBeDisabled();

      const loadOlderBtn = page.getByTestId("journal-load-older");
      const hadMorePages = await loadOlderBtn.isVisible().catch(() => false);
      if (hadMorePages) {
        expect(await loadOlderBtn.getAttribute("disabled")).toBeNull();
        // CONT-013: Load older stays reachable & works even while the local filter matches 0 rows
        await Promise.all([
          page.waitForResponse(
            (r) => r.url().includes("/api/v1/human/events/recent") && r.url().includes("cursor=") && r.status() === 200,
            { timeout: 20_000 },
          ),
          loadOlderBtn.click(),
        ]);
        const afterOlderText = (await shownCount.textContent()) ?? "";
        const m2 = afterOlderText.match(/(\d+)\s*\/\s*(\d+)/);
        expect(m2).not.toBeNull();
        expect(Number(m2![2])).toBeGreaterThanOrEqual(initialLoaded);
      }

      await searchInput.fill("");

      // 5. Charts: switch Journal trend windows 1h -> 24h -> 7d cleanly via keyboard/click
      for (const win of ["24h", "7d", "1h"] as const) {
        const btn = page.getByTestId(`journal-trend-${win}`);
        await btn.focus();
        await Promise.all([
          page.waitForResponse(
            (r) => r.url().includes("/api/v1/human/journal/trends") && r.status() === 200,
            { timeout: 20_000 },
          ),
          page.keyboard.press("Enter"),
        ]);
      }

      // 6. CONT-027: Markdown export uses localized filter headings & decision labels (EN check)
      if (initialLoaded > 0) {
        await page.getByTestId("header-lang-toggle").click();
        await expect(shownCount).toContainText(/Rows shown \/ loaded/i);
        if (await wsBar.isVisible().catch(() => false)) {
          await expect(wsBar).toContainText("Workspace:");
        }
        await searchInput.fill("  a  ");
        const countAfterA = Number((((await shownCount.textContent()) ?? "").match(/(\d+)\s*\//) ?? ["", "0"])[1]);
        if (countAfterA === 0) {
          await searchInput.fill("");
        }
        if (!(await page.getByTestId("journal-export-menu").isDisabled())) {
          await page.getByTestId("journal-export-menu").click();
          const [download] = await Promise.all([
            page.waitForEvent("download"),
            page.getByTestId("journal-export-md").click(),
          ]);
          const dlPath = await download.path();
          expect(dlPath).toBeTruthy();
          const md = readFileSync(dlPath!, "utf8");
          if (countAfterA > 0) {
            expect(md).toMatch(/\*\*Active filters\*\*:.*Search:\s*a/i);
            expect(md).not.toMatch(/\brecherche:/i);
          }
        }
        await searchInput.fill("");
        await page.getByTestId("header-lang-toggle").click();
        await expect(shownCount).toContainText(/Lignes affichées \/ chargées/i);
      }

      // 7. CONT-015: Real network outage on Journal refresh shows alert + Retry without false EmptyState, then recovers
      const consoleBeforeJournalOffline = watchdog.consoleErrors.length;
      await adminCtx.setOffline(true);
      await page.getByTestId("nav-refresh-btn").click();
      await expect(journalRegion.locator('[role="alert"]').first()).toBeVisible({ timeout: 10_000 });
      await expect(journalRegion).not.toContainText(/Aucun événement sur cette sélection|Aucun événement enregistré|No events/i);
      const journalRetry = journalRegion.locator('[role="alert"]').first().getByRole("button", { name: /Réessayer|Retry/i });
      await expect(journalRetry).toBeVisible();
      expect(await journalRetry.getAttribute("disabled")).toBeNull();
      await snap(page, "02-journal-offline-alert.png");

      await adminCtx.setOffline(false);
      watchdog.consoleErrors.splice(consoleBeforeJournalOffline);
      watchdog.unexpectedHttpErrors.length = 0;
      await Promise.all([
        page.waitForResponse((r) => r.url().includes("/api/v1/human/events/recent") && r.status() === 200, {
          timeout: 20_000,
        }),
        journalRetry.click(),
      ]);
      await expect(shownCount).toBeVisible({ timeout: 15_000 });

      // 8. UsageView: distinct quota/allocation read timestamps (incl. empty page), offline alert + retry recovery
      await openUsage();
      await expect(page.getByTestId("quota-read-at")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("allocation-read-at")).toBeVisible({ timeout: 15_000 });
      await snap(page, "03-usage-desktop-fr-light.png");

      const consoleBeforeUsageOffline = watchdog.consoleErrors.length;
      await adminCtx.setOffline(true);
      await page.getByTestId("nav-refresh-btn").click();
      const usageBanner = page.getByTestId("usage-error-banner");
      await expect(usageBanner).toBeVisible({ timeout: 10_000 });
      await expect(usageBanner).toHaveAttribute("role", "alert");
      const usageRetry = page.getByTestId("usage-allocations-retry");
      await expect(usageRetry).toBeVisible();
      expect(await usageRetry.getAttribute("disabled")).toBeNull();
      await expect(page.getByTestId("usage-view")).not.toContainText(/Aucune allocation terminale|Aucune allocation enregistrée|No terminal allocations|No allocations/i);

      await adminCtx.setOffline(false);
      watchdog.consoleErrors.splice(consoleBeforeUsageOffline);
      watchdog.unexpectedHttpErrors.length = 0;
      await Promise.all([
        page.waitForResponse((r) => r.url().includes("/api/v1/human/admin/usage") && r.status() === 200, {
          timeout: 20_000,
        }),
        usageRetry.click(),
      ]);
      await expect(usageBanner).toHaveCount(0, { timeout: 15_000 });
      await expect(page.getByTestId("quota-read-at")).toBeVisible();
      await expect(page.getByTestId("allocation-read-at")).toBeVisible();

      // 9. Browser history navigation (back/forward) + Responsive 1440/768/390 Dark mode check
      await openJournal();
      await page.getByTestId("nav-overview").click();
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await page.goBack();
      await expect(page.locator("main")).toBeVisible({ timeout: 15_000 });
      await openJournal();

      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await page.waitForTimeout(250);
      await snap(page, "04-journal-desktop-fr-dark.png");
      for (const vp of [
        { width: 1920, height: 1080 },
        { width: 768, height: 1024 },
        { width: 390, height: 844 },
      ]) {
        await page.setViewportSize(vp);
        await page.waitForTimeout(150);
        await assertNoHorizontalOverflow(page);
      }
      await snap(page, "05-journal-mobile-390-dark.png");

      await page.setViewportSize({ width: 1440, height: 900 });
      await openUsage();
      await snap(page, "06-usage-desktop-fr-dark.png");
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(150);
      await assertNoHorizontalOverflow(page);
      await snap(page, "07-usage-mobile-390-dark.png");

      // Restore desktop viewport & light mode (theme toggle lives in desktop header, collapsed on 390px)
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).not.toHaveAttribute("data-theme", "dark");

      // 10. Hard F5 reload -> re-authenticate -> wait for Overview settle, then open Journal cleanly
      await page.reload({ waitUntil: "domcontentloaded" });
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await page.waitForTimeout(400);
      await Promise.all([
        page.waitForResponse((r) => r.url().includes("/api/v1/human/journal/trends") && r.status() === 200, {
          timeout: 20_000,
        }),
        openJournal(),
      ]);
      await expect(page.getByTestId("journal-shown-count")).toBeVisible();

      // 11. Second independent session (Personal standard user): Journal visible, Usage admin denied
      const userCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const userPage = await userCtx.newPage();
      const userWatchdog = await attachPageWatchdog(userPage);
      try {
        await loginViaOidc(userPage, { username: STANDARD_USER, password: STANDARD_PASS }, "personal");
        await userPage.getByTestId("nav-journal").click();
        await expect(userPage.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
        await expect(userPage.getByTestId("journal-shown-count")).toBeVisible({ timeout: 15_000 });
        expect(await userPage.getByTestId("nav-usage").count()).toBe(0);
        const directUsage = await userPage.request.get(`${LIVE_BASE_URL}/api/v1/human/admin/usage?limit=10`);
        expect([401, 403]).toContain(directUsage.status());
        await userWatchdog.assertClean();
      } finally {
        await userCtx.close();
      }

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await adminCtx.setOffline(false).catch(() => {});
      await adminCtx.close();
    }
  });
});
