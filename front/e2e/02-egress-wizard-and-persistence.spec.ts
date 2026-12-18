import { expect, test } from "@playwright/test";
import {
  ADMIN_PASS,
  ADMIN_USER,
  attachPageWatchdog,
  loginViaOidc,
  maybeSaveEvidenceScreenshot,
  saveSanitizedFailureDiagnostics,
  waitForJsonResponse,
} from "./helpers/live-stack.ts";

test.describe("Egress Wizard, Live Simulation, Opt-In AI Fix, Duplicate, Revoke & F5 Persistence", () => {
  test("creates an egress rule via guided wizard + AI SSRF fix, proves real F5 persistence, duplicates, inspects, and cleans up idempotently", async ({
    page,
  }, testInfo) => {
    const watchdog = await attachPageWatchdog(page);

    try {
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible();

      // Open Egress Policy Wizard
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();

      // Exercise Bulk Import + Clear All controls inside Wizard before building final rule
      await page.getByTestId("egress-wizard-bulk-toggle").click();
      await expect(page.getByTestId("egress-wizard-bulk-panel")).toBeVisible();
      await page.getByTestId("egress-wizard-bulk-input").fill("crates.io:443\nregistry.npmjs.org:443");
      await page.getByTestId("egress-wizard-bulk-apply").click();
      await page.getByTestId("egress-wizard-clear-all").click();

      // Pick known host api.github.com via searchable Combobox
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("api.github.com");
      const knownOpt = page.getByTestId("egress-wizard-host-combobox-option-api.github.com");
      if (await knownOpt.isVisible().catch(() => false)) {
        await knownOpt.click();
      } else {
        await page.getByTestId("egress-wizard-host-combobox-custom").click();
      }
      await page.getByTestId("egress-wizard-add-dest").click();

      // Intentionally add an SSRF cloud metadata host to trigger real conflict + Opt-in AI Explain/Fix!
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("169.254.169.254");
      await page.getByTestId("egress-wizard-host-combobox-custom").click();
      await page.getByTestId("egress-wizard-port-input").fill("80");
      await page.getByTestId("egress-wizard-add-dest").click();

      // Step 2: Live Simulation -> detects SSRF conflict & disables Next!
      const simConflict = await waitForJsonResponse<{ valid: boolean; conflicts: unknown[] }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("egress-wizard-simulate-btn").click(),
      );
      expect(simConflict.valid).toBe(false);
      expect(simConflict.conflicts.length).toBeGreaterThan(0);
      await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible();
      await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeDisabled();

      // Opt-in Safe AI Explain & Fix (NEVER auto-applied silently!)
      const explainJson = await waitForJsonResponse<{ auto_applied: boolean; server_validation: { valid: boolean } }>(
        page,
        "/api/v1/human/policy/explain",
        () => page.getByTestId("egress-wizard-ai-explain-btn").click(),
      );
      expect(explainJson.auto_applied).toBe(false);
      expect(explainJson.server_validation.valid).toBe(true);
      await expect(page.getByTestId("egress-wizard-ai-proposal")).toBeVisible();
      await expect(page.getByTestId("egress-wizard-ai-validation-badge")).toBeVisible();
      await maybeSaveEvidenceScreenshot(page, "05-egress-wizard-ai-proposal");

      // Explicit human click to apply server-validated proposal -> auto re-simulates green!
      const reSimJson = await waitForJsonResponse<{ valid: boolean }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("egress-wizard-apply-ai-btn").click(),
      );
      expect(reSimJson.valid).toBe(true);
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled();

      // Step 3: Human Diff Preview -> verify Back button works cleanly -> return to Step 3 -> Confirm commit
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();
      await page.getByTestId("egress-wizard-back-btn").click();
      await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible();
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();

      await Promise.all([
        page.waitForResponse((res) => res.url().endsWith("/api/v1/egress/policies/replace") && res.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
      await expect(page.getByText("api.github.com")).toBeVisible();
      await maybeSaveEvidenceScreenshot(page, "06-egress-active-rule");

      // Search filter, Protocol filter pills, and Portable JSON Export on active policy card
      await page.getByTestId("egress-dest-search").fill("github");
      await expect(page.getByTestId("egress-dest-pill")).toHaveCount(1);
      await page.getByTestId("egress-dest-search").fill("");
      await page.getByTestId("egress-proto-https").click();
      await expect(page.getByTestId("egress-proto-https")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("egress-proto-all").click();
      await expect(page.getByTestId("egress-proto-all")).toHaveAttribute("aria-pressed", "true");
      const egressExportPromise = page.waitForEvent("download");
      await page.getByTestId("egress-policy-actions-menu").first().click();
      await page.getByTestId("egress-export-btn").first().click();
      const egressExport = await egressExportPromise;
      expect(egressExport.suggestedFilename()).toMatch(/^ai-guard-egress-rev-\d+\.json$/);

      // Structured Inspection Drawer (verify collapsed cryptographic proof tab!)
      await page.getByTestId("egress-inspect-btn").first().click();
      await expect(page.getByTestId("egress-inspection-drawer")).toBeVisible();
      const cryptoBtn = page.getByTestId("egress-inspection-drawer-crypto-proof").locator("button").first();
      await expect(cryptoBtn).toHaveAttribute("aria-expanded", "false");
      await page.keyboard.press("Escape");

      // 1-Click Duplicate Rule pre-fills wizard
      await page.getByTestId("egress-policy-actions-menu").first().click();
      await page.getByTestId("egress-duplicate-btn").first().click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();
      await expect(page.getByTestId("egress-wizard-modal").getByText("api.github.com:443")).toBeVisible();
      await page.keyboard.press("Escape");

      // REAL F5 PERSISTENCE CHECK: reload browser, re-enter via OIDC (in-memory bearer cleared on reload!),
      // navigate back to Accès réseau and assert real backend persistence of api.github.com!
      await page.reload({ waitUntil: "domcontentloaded" });
      await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
      await page.getByTestId("nav-egress").click();
      await expect(page.getByText("api.github.com")).toBeVisible({ timeout: 15_000 });

      // Idempotent cleanup: Revoke the test policy so consecutive E2E runs start cleanly!
      const actionsMenu = page.getByTestId("egress-policy-actions-menu").first();
      if (await actionsMenu.isVisible().catch(() => false)) {
        await actionsMenu.click();
        const revokeBtn = page.getByTestId("egress-revoke-btn").first();
        if (await revokeBtn.isVisible().catch(() => false)) {
          await revokeBtn.click();
          await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
          await Promise.all([
            page.waitForResponse((res) => res.url().endsWith("/api/v1/egress/policies/revoke") && res.status() === 200),
            page.getByTestId("egress-revoke-dialog-confirm").click(),
          ]);
          await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden();
        }
      }

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    }
  });
});
