import { expect, test } from "@playwright/test";
import {
  assertNoHorizontalOverflow,
  attachPageWatchdog,
  loginViaOidc,
  saveSanitizedFailureDiagnostics,
  waitForJsonResponse,
} from "./helpers/live-stack.ts";
import { resolveDemoCredentials } from "./demos/helpers/demo-kit.ts";

test.describe("M52 Extended Live Suite — Multi-Tenant Concurrent Tabs, 0ms Double-Click Egress & FR/EN Parity", () => {
  test("isolates concurrent Entreprise A vs Entreprise B sessions, enforces single egress replace on 0ms double-click, and toggles FR/EN + Dark/Light cleanly", async ({
    browser,
  }, testInfo) => {
    const ctxA = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const ctxB = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const pageA = await ctxA.newPage();
    const pageB = await ctxB.newPage();
    const wdA = await attachPageWatchdog(pageA);
    const wdB = await attachPageWatchdog(pageB);

    try {
      const credsA = resolveDemoCredentials("local", "admin-entreprise-a");
      const credsB = resolveDemoCredentials("local", "admin-entreprise-b");

      // Authenticate both tenants concurrently in isolated browser contexts
      await Promise.all([
        loginViaOidc(pageA, credsA, "administration"),
        loginViaOidc(pageB, credsB, "administration"),
      ]);

      // Navigate both to Egress view
      await Promise.all([
        pageA.getByTestId("nav-egress").click(),
        pageB.getByTestId("nav-egress").click(),
      ]);
      await expect(pageA.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(pageB.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });

      // Publish a unique canary destination ONLY on Entreprise A via synchronous 0ms double-click on confirm!
      const canaryHost = "m52-canary-asterive.example.org";
      let replacePostCount = 0;
      pageA.on("request", (req) => {
        if (req.method() === "POST" && req.url().endsWith("/api/v1/egress/policies/replace")) {
          replacePostCount += 1;
        }
      });

      await pageA.getByTestId("egress-open-wizard").click();
      await expect(pageA.getByTestId("egress-wizard-step-1")).toBeVisible();
      await pageA.getByTestId("egress-wizard-host-combobox").click();
      await pageA.getByTestId("egress-wizard-host-combobox-search").fill(canaryHost);
      const exactOpt = pageA.getByTestId(`egress-wizard-host-combobox-option-${canaryHost}`);
      if (await exactOpt.isVisible().catch(() => false)) {
        await exactOpt.click();
      } else {
        await pageA.getByTestId("egress-wizard-host-combobox-custom").click();
      }
      await pageA.getByTestId("egress-wizard-add-dest").click();

      const simRes = await waitForJsonResponse<{ valid: boolean }>(
        pageA,
        "/api/v1/human/policy/simulate",
        () => pageA.getByTestId("egress-wizard-simulate-btn").click(),
      );
      expect(simRes.valid).toBe(true);
      await pageA.getByTestId("egress-wizard-next-btn").click();
      await expect(pageA.getByTestId("egress-wizard-step-3")).toBeVisible();

      // True 0ms synchronous double-click on Confirm -> committingRef MUST guarantee strictly 1 POST!
      await Promise.all([
        pageA.waitForResponse(
          (res) => res.url().endsWith("/api/v1/egress/policies/replace") && res.status() === 200,
        ),
        pageA.getByTestId("egress-wizard-confirm-btn").evaluate((el: HTMLElement) => {
          el.click();
          el.click();
        }),
      ]);
      await expect(pageA.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 15_000 });
      await pageA.waitForTimeout(400);
      expect(replacePostCount, "Synchronous 0ms double-click MUST issue strictly 1 replace POST").toBe(1);
      await expect(pageA.getByText(canaryHost).first()).toBeVisible({ timeout: 10_000 });

      // Refresh Entreprise B concurrently -> MUST NOT see Entreprise A's policy!
      await pageB.getByTestId("nav-refresh-btn").click();
      await pageB.waitForTimeout(800);
      await expect(pageB.getByText("Entreprise B").first()).toBeVisible();
      await expect(pageB.getByText(canaryHost)).toHaveCount(0);

      // Rapid FR -> EN + Light -> Dark toggling across views on Page A
      await pageA.getByTestId("header-lang-toggle").click();
      await expect(pageA.locator("html")).toHaveAttribute("lang", "en");
      await pageA.getByTestId("header-theme-toggle").click();
      for (const nav of ["nav-overview", "nav-approvals", "nav-egress", "nav-journal"] as const) {
        await pageA.getByTestId(nav).click();
        await pageA.waitForTimeout(300);
        await assertNoHorizontalOverflow(pageA);
        const broken = await pageA.evaluate(() => {
          const t = document.body.innerText || "";
          return /\bundefined\b/.test(t) || /\bNaN\b/.test(t) || t.includes("[object Object]");
        });
        expect(broken, `No broken text in EN Dark on ${nav}`).toBe(false);
      }
      // Restore FR + Light cleanly
      await pageA.getByTestId("header-lang-toggle").click();
      await expect(pageA.locator("html")).toHaveAttribute("lang", "fr");
      await pageA.getByTestId("header-theme-toggle").click();

      await wdA.assertClean();
      await wdB.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(pageA, testInfo, wdA, err);
      throw err;
    } finally {
      await ctxA.close();
      await ctxB.close();
    }
  });
});
