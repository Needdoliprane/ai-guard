import { expect, test } from "@playwright/test";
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
  waitForJsonResponse,
} from "./helpers/live-stack.ts";

test.describe("M80 Live E2E — All 7 Egress Browser Views, Live Simulator, Honest Coverage, Revocation & RBAC", () => {
  test("exercises all 7 egress_* views (FR+EN, Light+Dark, 1920/768/390px, F5 persistence) and verifies 2nd-session personal RBAC isolation", async ({
    browser,
  }, testInfo) => {
    const adminCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    const page = await adminCtx.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-summary-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-tabs-list")).toBeVisible();

      // 1. Live Read-Only Simulator: SSRF blocked & default-deny unknown host (mutated=false)
      await expect(page.getByTestId("egress-live-simulator")).toBeVisible();
      await page.getByTestId("egress-sim-host-input").fill("169.254.169.254");
      await page.getByTestId("egress-sim-port-input").fill("80");
      await page.getByTestId("egress-sim-protocol-select").selectOption("http");
      const ssrfSim = await waitForJsonResponse<{ verdict: string; ssrf_blocked: boolean; mutated: boolean }>(
        page,
        "/api/v1/human/egress/simulate",
        () => page.getByTestId("egress-sim-submit-btn").click(),
      );
      expect(ssrfSim.verdict).toBe("deny");
      expect(ssrfSim.ssrf_blocked).toBe(true);
      expect(ssrfSim.mutated).toBe(false);
      await expect(page.getByTestId("egress-sim-ssrf-badge")).toBeVisible();

      // 2. Create a bounded egress rule (api.github.com:443) via Wizard, then simulate ALLOW
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("api.github.com");
      const knownOpt = page.getByTestId("egress-wizard-host-combobox-option-api.github.com");
      if (await knownOpt.isVisible().catch(() => false)) {
        await knownOpt.click();
      } else {
        await page.getByTestId("egress-wizard-host-combobox-custom").click();
      }
      await page.getByTestId("egress-wizard-add-dest").click();
      await waitForJsonResponse<{ valid: boolean }>(page, "/api/v1/human/policy/simulate", () =>
        page.getByTestId("egress-wizard-simulate-btn").click(),
      );
      await page.getByTestId("egress-wizard-next-btn").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();

      await page.getByTestId("egress-sim-host-input").fill("api.github.com");
      await page.getByTestId("egress-sim-port-input").fill("443");
      await page.getByTestId("egress-sim-protocol-select").selectOption("https");
      const allowSim = await waitForJsonResponse<{ verdict: string; mutated: boolean }>(
        page,
        "/api/v1/human/egress/simulate",
        () => page.getByTestId("egress-sim-submit-btn").click(),
      );
      expect(allowSim.verdict).toBe("allow");
      expect(allowSim.mutated).toBe(false);
      await expect(page.getByTestId("egress-sim-verdict-badge")).toBeVisible();

      // 3. View 1: État & Couverture (honest sensor + opaque TLS + remote tools)
      const covJson = await waitForJsonResponse<{
        default_policy: string;
        tls_inspection: { inspects_payload: boolean };
      }>(page, "/api/v1/human/egress/coverage", () => page.getByTestId("egress-tab-coverage").click());
      expect(covJson.default_policy).toBe("deny_all");
      expect(covJson.tls_inspection.inspects_payload).toBe(false);
      await expect(page.getByTestId("egress-coverage-panel")).toBeVisible();
      await expect(page.getByTestId("egress-direct-sensor-badge")).toBeVisible();
      await expect(page.getByTestId("egress-tls-opaque-badge")).toBeVisible();
      await expect(page.getByTestId("egress-remote-tools-badges")).toBeVisible();

      // 4. View 3: Demandes en attente
      await waitForJsonResponse(page, "/api/v1/human/egress/attempts", () =>
        page.getByTestId("egress-tab-pending").click(),
      );
      await expect(page.getByTestId("egress-pending-panel")).toBeVisible();

      // 5. View 4: Approbations temporaires bornées
      await waitForJsonResponse(page, "/api/v1/human/egress/grants", () =>
        page.getByTestId("egress-tab-grants").click(),
      );
      await expect(page.getByTestId("egress-grants-panel")).toBeVisible();
      await expect(page.getByTestId("egress-grant-card").first()).toBeVisible();
      await page.getByTestId("egress-grant-inspect-btn").first().click();
      await expect(page.getByTestId("egress-inspection-drawer")).toBeVisible();
      await page.keyboard.press("Escape");

      // 6. View 6 & View 7: Journal corrélé & Refus/blocages
      await page.getByTestId("egress-tab-attempts").click();
      await expect(page.getByTestId("egress-attempts-panel")).toBeVisible();
      await page.getByTestId("egress-tab-denied").click();
      await expect(page.getByTestId("egress-denied-panel")).toBeVisible();

      // 7. View 5: Révocations en direct + ConfirmDialog + durable progression + F5 persistence
      await page.getByTestId("egress-tab-revocations").click();
      await expect(page.getByTestId("egress-revocations-panel")).toBeVisible();
      await expect(page.getByTestId("egress-revocation-stepper").first()).toBeVisible();
      await page.getByTestId("egress-live-revoke-btn").first().click();
      await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/revoke") && r.status() === 200),
        page.waitForResponse((r) => r.url().includes("/api/v1/human/egress/grants") && r.status() === 200),
        page.getByTestId("egress-revoke-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden();
      await expect(page.getByTestId("egress-live-revoke-btn")).toHaveCount(0, { timeout: 15_000 });
      await expect(page.getByTestId("egress-grant-status-badge").first()).toContainText(/En application|Révoquée|Enforcing|Revoked/i, {
        timeout: 15_000,
      });

      // F5 reload confirms durable revocation persisted on server
      await page.reload({ waitUntil: "domcontentloaded" });
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await page.getByTestId("nav-egress").click();
      await page.getByTestId("egress-tab-revocations").click();
      await expect(page.getByTestId("egress-revocations-panel")).toBeVisible();
      await expect(page.getByTestId("egress-grant-status-badge").first()).toContainText(/En application|Révoquée|Enforcing|Revoked/i, {
        timeout: 15_000,
      });

      // 8. EN locale + Dark theme + 768px & 390px zero horizontal overflow
      await page.getByTestId("header-lang-toggle").click();
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await page.getByTestId("egress-tab-coverage").click();
      await expect(page.getByTestId("egress-coverage-panel")).toBeVisible();

      for (const vp of [
        { width: 1920, height: 1080 },
        { width: 768, height: 1024 },
        { width: 390, height: 844 },
      ]) {
        await page.setViewportSize(vp);
        await page.waitForTimeout(150);
        await assertNoHorizontalOverflow(page);
      }

      // 9. Second browser session (Personal standard user): zero mutation controls, zero 403 UI, 403 on direct replace
      const userCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const userPage = await userCtx.newPage();
      const userWatchdog = await attachPageWatchdog(userPage);
      try {
        await loginViaOidc(userPage, { username: STANDARD_USER, password: STANDARD_PASS }, "personal");
        await userPage.getByTestId("nav-egress").click();
        await expect(userPage.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
        expect(await userPage.getByTestId("egress-open-wizard").count()).toBe(0);
        expect(await userPage.getByTestId("egress-live-revoke-btn").count()).toBe(0);
        await userPage.getByTestId("egress-tab-coverage").click();
        await expect(userPage.getByTestId("egress-coverage-panel")).toBeVisible();

        const unauthReplace = await userPage.request.post(`${LIVE_BASE_URL}/api/v1/egress/policies/replace`, {
          headers: { "content-type": "application/json" },
          data: "{}",
        });
        expect([401, 403]).toContain(unauthReplace.status());
        await userWatchdog.assertClean();
      } finally {
        await userCtx.close();
      }

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await adminCtx.close();
    }
  });
});
