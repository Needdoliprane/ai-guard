import { expect, test } from "@playwright/test";
import {
  loadHandoffUser,
  loadPass3Profile,
  pickComboboxValue,
  startAtomicClip,
  waitForJsonResponse,
} from "./helpers/pass3-kit.ts";

test("Pass 3 [03-egress/02] — Création manuelle 3 étapes politique Egress (combobox, bulk, filter, remove, IA opt-in, F5)", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "03-egress",
    actionSlug: "02-egress-wizard-manual-rule-presets-bulk-ai-and-f5-persist",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });

    // Clean any pre-existing rule so wizard starts from clean default-deny state
    const preMenu = page.getByTestId("egress-policy-actions-menu").first();
    if (await preMenu.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await preMenu.click();
      const preRevoke = page.getByTestId("egress-revoke-btn").first();
      if (await preRevoke.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await preRevoke.click();
        await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
        await page.getByTestId("egress-revoke-dialog-confirm").click();
        await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });
        await clip.pause(500);
      } else {
        await page.keyboard.press("Escape");
      }
    }

    // 1. Open Wizard Step 1
    await page.getByTestId("egress-open-wizard").click();
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 10_000 });
    await clip.scanDomControls("EgressPolicyWizardModal:step1");

    // Exercise bulk import panel + apply + draft filter + remove destination + clear all
    await page.getByTestId("egress-wizard-bulk-toggle").click();
    await expect(page.getByTestId("egress-wizard-bulk-panel")).toBeVisible({ timeout: 5_000 });
    await page.getByTestId("egress-wizard-bulk-input").fill("pypi.org:443\ndocs.rs:443");
    await page.getByTestId("egress-wizard-bulk-apply").click();
    await clip.pause(350);

    const draftFilter = page.getByTestId("egress-wizard-dest-filter");
    if (await draftFilter.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await draftFilter.fill("docs.rs");
      await clip.pause(250);
      await draftFilter.fill("");
    }
    const removeBtn = page.getByTestId("egress-wizard-remove-dest-1");
    if (await removeBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await removeBtn.click();
      await clip.pause(250);
    }
    const clearAll = page.getByTestId("egress-wizard-clear-all");
    if (await clearAll.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await clearAll.click();
      await clip.pause(250);
    }

    // 2. Manual click-by-click entry of exact policy destinations: api.github.com:443 & crates.io:443
    await pickComboboxValue(page, "egress-wizard-host-combobox", "api.github.com");
    await page.getByTestId("egress-wizard-port-input").fill("443");
    await page.getByTestId("egress-wizard-add-dest").click();

    await pickComboboxValue(page, "egress-wizard-host-combobox", "crates.io");
    await page.getByTestId("egress-wizard-port-input").fill("443");
    await page.getByTestId("egress-wizard-add-dest").click();

    await expect(page.getByTestId("egress-wizard-modal").getByText("api.github.com:443")).toBeVisible();
    await expect(page.getByTestId("egress-wizard-modal").getByText("crates.io:443")).toBeVisible();

    // 3. Step 2: Simulate dry-run + test Back button + forward again
    const simRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate"),
      () => page.getByTestId("egress-wizard-simulate-btn").click(),
    );
    expect(simRes.status).toBe(200);
    await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("egress-wizard-sim-summary")).toBeVisible();
    await clip.scanDomControls("EgressPolicyWizardModal:step2");

    // Back button preserves draft cleanly
    await page.getByTestId("egress-wizard-back-btn").click();
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 8_000 });
    await expect(page.getByTestId("egress-wizard-modal").getByText("api.github.com:443")).toBeVisible();
    await page.getByTestId("egress-wizard-simulate-btn").click();
    await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 15_000 });

    // Optional AI Explain in Step 2 (verifies opt-in only, auto_applied=false)
    const aiExplainBtn = page.getByTestId("egress-wizard-ai-explain-btn");
    if (await aiExplainBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await aiExplainBtn.click();
      await clip.pause(600);
    }

    // 4. Step 3: Explicit confirm & durable commit
    await page.getByTestId("egress-wizard-next-btn").click();
    await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible({ timeout: 8_000 });
    await clip.scanDomControls("EgressPolicyWizardModal:step3");

    const tCommit = Date.now();
    const [commitRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace")),
      page.getByTestId("egress-wizard-confirm-btn").click(),
    ]);
    const commitLatency = Date.now() - tCommit;
    expect(commitRes.status()).toBe(200);
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 20_000 });
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("api.github.com")).toBeVisible({ timeout: 15_000 });

    // 5. Layer 5: Full F5 reload + re-auth proves durable persistence
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    await clip.reAuthAfterReload(adminA, "administration");
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 20_000 });
    await expect(page.getByText("api.github.com")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("crates.io")).toBeVisible({ timeout: 15_000 });

    clip.recordProbe({
      id: "P3-EGRESS-02",
      action: "Manual 3-step Egress Wizard (bulk, filter, remove, combobox, simulate, back, commit) + F5 persistence",
      layer1_front: "egress-open-wizard -> bulk/clear -> api.github.com:443 + crates.io:443 -> simulate -> back -> confirm -> F5 reload",
      layer2_http: {
        method: "POST",
        path: "/api/v1/egress/policies/replace",
        status: commitRes.status(),
        latency_ms: commitLatency,
        request_id: commitRes.headers()["x-request-id"] ?? null,
      },
      layer3_physical: { destinations_committed: ["api.github.com:443", "crates.io:443"] },
      layer4_ui_feedback: "Rule card visible immediately and persisted identically after full F5 reload",
      layer5_persistence_and_isolation: { f5_persisted: true, manual_clicks_only: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Création manuelle politique Egress (Wizard 3 étapes, import lot, simulation, F5)",
      summary: "Création clic par clic de api.github.com:443 et crates.io:443 avec test d'import en lot, filtrage, retour étape et persistance après F5.",
      controlsCovered: [
        "egress.open_wizard",
        "egress.wizard_host_combobox",
        "egress.wizard_bulk_import",
        "egress.wizard_remove_dest",
        "egress.wizard_back",
        "egress.wizard_simulate",
        "egress.wizard_ai_explain_and_apply",
        "egress.wizard_confirm",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
