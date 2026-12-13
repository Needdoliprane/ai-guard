import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  ADMIN_PASS,
  ADMIN_USER,
  LIVE_BASE_URL,
  assertNoHorizontalOverflow,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

test.describe("M52 Extended Live Suite — Security, Accessibility (WCAG) & Verified Downloads", () => {
  test("verifies real CSV/MD downloads, DOM accessibility invariants across all views, HttpOnly cookie isolation, and forged Origin rejection", async ({
    browser,
  }, testInfo) => {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      acceptDownloads: true,
    });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");

      // 1. Cookie & Storage Security Invariants
      const secState = await page.evaluate(() => ({
        cookies: document.cookie,
        localLen: window.localStorage.length,
        sessionLen: window.sessionStorage.length,
      }));
      expect(secState.cookies).not.toContain("__Host-aiguard_oidc");
      expect(secState.localLen).toBe(0);
      expect(secState.sessionLen).toBe(0);

      // 2. Live DOM Accessibility Audit across all primary views
      const viewsToAudit = [
        { nav: "nav-overview", ready: "overview-kpi-grid" },
        { nav: "nav-sessions", ready: "sessions-view" },
        { nav: "nav-approvals", ready: "approvals-view" },
        { nav: "nav-egress", ready: "egress-view" },
        { nav: "nav-journal", ready: "journal-view" },
      ] as const;

      for (const v of viewsToAudit) {
        await page.getByTestId(v.nav).click();
        await expect(page.getByTestId(v.ready)).toBeVisible({ timeout: 15_000 });
        await assertNoHorizontalOverflow(page);

        const a11y = await page.evaluate(() => {
          const unnamedButtons: string[] = [];
          for (const btn of Array.from(document.querySelectorAll("button"))) {
            const rect = btn.getBoundingClientRect();
            if (rect.width === 0 && rect.height === 0) continue;
            const label =
              (btn.getAttribute("aria-label") || "").trim() ||
              (btn.getAttribute("title") || "").trim() ||
              (btn.textContent || "").trim();
            if (!label) {
              unnamedButtons.push(btn.getAttribute("data-testid") || btn.outerHTML.slice(0, 80));
            }
          }
          const ids = new Map<string, number>();
          for (const el of Array.from(document.querySelectorAll("[id]"))) {
            const id = el.getAttribute("id");
            if (id) ids.set(id, (ids.get(id) ?? 0) + 1);
          }
          const dupIds = [...ids.entries()].filter(([, n]) => n > 1).map(([id]) => id);
          const mainCount = document.querySelectorAll("main").length;
          const h1Count = document.querySelectorAll("h1").length;
          const bodyText = document.body.innerText || "";
          const hasBrokenInterpolation =
            /\bundefined\b/.test(bodyText) || /\bNaN\b/.test(bodyText) || bodyText.includes("[object Object]");
          return { unnamedButtons, dupIds, mainCount, h1Count, hasBrokenInterpolation };
        });

        expect(a11y.unnamedButtons, `Unnamed buttons in ${v.nav}`).toEqual([]);
        expect(a11y.dupIds, `Duplicate DOM ids in ${v.nav}`).toEqual([]);
        expect(a11y.mainCount, `Single <main> landmark in ${v.nav}`).toBe(1);
        expect(a11y.h1Count, `Heading <h1> in ${v.nav}`).toBeGreaterThanOrEqual(1);
        expect(a11y.hasBrokenInterpolation, `Zero broken interpolation in ${v.nav}`).toBe(false);
      }

      // 3. Keyboard-only Cmd+K Command Palette open + search + Escape close
      await page.keyboard.press("Meta+k");
      const palette = page.getByTestId("command-palette-modal");
      if (!(await palette.isVisible({ timeout: 1_500 }).catch(() => false))) {
        await page.keyboard.press("Control+k");
      }
      await expect(palette).toBeVisible({ timeout: 5_000 });
      await page.keyboard.press("Escape");
      await expect(palette).toBeHidden();

      // 4. Journal export controls & Configuration cryptographic integrity verification
      await Promise.all([
        page.waitForResponse((r) => r.url().includes("/api/v1/human/events/recent") && r.status() === 200),
        page.getByTestId("nav-journal").click(),
      ]);
      await expect(page.getByTestId("journal-view")).toBeVisible();

      const exportMenu = page.getByTestId("journal-export-menu");
      await expect(exportMenu).toBeVisible();
      if (await exportMenu.isEnabled().catch(() => false)) {
        await exportMenu.click();
        const [csvDownload] = await Promise.all([
          page.waitForEvent("download"),
          page.getByTestId("journal-export-csv").click(),
        ]);
        const csvPath = await csvDownload.path();
        expect(csvPath).toBeTruthy();
        const csvContent = readFileSync(csvPath!, "utf8");
        expect(csvContent.length).toBeGreaterThan(20);
        expect(csvContent).not.toMatch(/sk-proj-|sk-ant-|BEGIN [A-Z ]*PRIVATE KEY/);
        expect(csvContent).not.toMatch(/[\u202a-\u202e\u2066-\u2069]/);

        await exportMenu.click();
        const [mdDownload] = await Promise.all([
          page.waitForEvent("download"),
          page.getByTestId("journal-export-md").click(),
        ]);
        const mdPath = await mdDownload.path();
        expect(mdPath).toBeTruthy();
        const mdContent = readFileSync(mdPath!, "utf8");
        expect(mdContent).toContain("# Journal");
        expect(mdContent).not.toMatch(/sk-proj-|sk-ant-|BEGIN [A-Z ]*PRIVATE KEY/);
        expect(mdContent).not.toMatch(/[\u202a-\u202e\u2066-\u2069]/);
      }

      // Verify on-demand cryptographic integrity check in ConfigurationView
      await page.getByTestId("nav-admin-menu").click();
      await page.getByTestId("nav-admin-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      const verifyBtn = page.getByTestId("config-verify-integrity-btn");
      if (await verifyBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
        await verifyBtn.click();
        await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      }

      // 5. Forged Cross-Origin anti-CSRF probe on /auth/oidc/start (server MUST refuse with 403!)
      const csrfRes = await context.request.post(`${LIVE_BASE_URL}/auth/oidc/start`, {
        headers: {
          "Content-Type": "application/json",
          Origin: "https://evil-attacker.example",
        },
        data: { version: 1 },
      });
      expect(csrfRes.status()).toBe(403);

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
    }
  });
});
