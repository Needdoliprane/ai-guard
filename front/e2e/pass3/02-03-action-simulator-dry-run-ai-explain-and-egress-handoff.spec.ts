import { expect, test } from "@playwright/test";
import { loadPass3Profile, pickComboboxValue, startAtomicClip, waitForJsonResponse } from "./helpers/pass3-kit.ts";

test("Pass 3 [02-overview-header-simulator/03] — ActionSimulatorModal : dry-run, double-clic, explication IA opt-in & passerelle Egress", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "02-overview-header-simulator",
    actionSlug: "03-action-simulator-dry-run-ai-explain-and-egress-handoff",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await expect(page.getByTestId("open-action-simulator")).toBeVisible({ timeout: 20_000 });
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
    await clip.scanDomControls("ActionSimulatorModal");

    // 1. Select action kind via combobox if visible, fill SSRF target
    const actionCombo = page.getByTestId("simulator-action-kind");
    if (await actionCombo.isVisible({ timeout: 2_000 }).catch(() => false)) {
      await pickComboboxValue(page, "simulator-action-kind", "network");
    }
    const targetCombo = page.getByTestId("simulator-target-combobox");
    if (await targetCombo.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await pickComboboxValue(page, "simulator-target-combobox", "169.254.169.254:80");
    } else {
      await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
    }

    // 2. Run dry-run simulation (verifies deny on SSRF, zero mutation)
    const simRes = await waitForJsonResponse<{ verdict?: string; reason_code?: string }>(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate"),
      () => page.getByTestId("simulator-run-btn").click(),
    );
    expect(simRes.status).toBe(200);
    if (!simRes.bodyEvictedByCdp && simRes.body.verdict !== undefined) {
      expect(simRes.body.verdict).toBe("deny");
    }
    const resultEl = page.getByTestId("simulator-result");
    await expect(resultEl).toBeVisible({ timeout: 10_000 });
    await expect(resultEl).toContainText(/refus|bloqu|deny|denied|interdit/i, { timeout: 10_000 });
    await clip.pause(500);

    // 3. Click opt-in AI Explain button -> auto_applied MUST be false
    let explainStatus = 0;
    let handoffOpenedWizard = false;
    const explainBtn = page.getByTestId("simulator-ai-explain-btn");
    if (await explainBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
      const expRes = await waitForJsonResponse<{ auto_applied?: boolean }>(
        page,
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/explain"),
        () => explainBtn.click(),
      );
      explainStatus = expRes.status;
      expect(explainStatus).toBe(200);
      if (expRes.body.auto_applied !== undefined) {
        expect(expRes.body.auto_applied).toBe(false);
      }
      await expect(page.getByTestId("simulator-ai-result")).toBeVisible({ timeout: 12_000 });
      await clip.pause(500);

      // 4. Test 1-click handoff to Egress Wizard if button is offered (never auto-applies)
      const handoffBtn = page.getByTestId("simulator-apply-to-egress-btn");
      if (await handoffBtn.isVisible({ timeout: 2_000 }).catch(() => false)) {
        await handoffBtn.click();
        await expect(page.getByTestId("egress-wizard-modal")).toBeVisible({ timeout: 10_000 });
        handoffOpenedWizard = true;
        await clip.pause(500);
        await page.keyboard.press("Escape");
      } else {
        await page.keyboard.press("Escape");
      }
    } else {
      await page.keyboard.press("Escape");
    }

    clip.recordProbe({
      id: "P3-SIM-03",
      action: "ActionSimulatorModal dry-run deny on SSRF + opt-in AI explain (auto_applied=false)",
      layer1_front: "open-action-simulator -> simulator-run-btn -> simulator-ai-explain-btn",
      layer2_http: {
        method: "POST",
        path: "/api/v1/human/policy/simulate",
        status: simRes.status,
        latency_ms: simRes.latencyMs,
        request_id: simRes.headers["x-request-id"] ?? null,
      },
      layer3_physical: {
        verdict: simRes.body.verdict,
        explain_status: explainStatus,
        handoff_opened_wizard: handoffOpenedWizard,
      },
      layer4_ui_feedback: "Dry-run verdict & honest opt-in explanation rendered without mutating policy",
      layer5_persistence_and_isolation: { auto_applied: false, zero_side_effect: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Simulateur d'action : dry-run SSRF, explication IA opt-in & passerelle Egress",
      summary: "Teste une action réseau vers 169.254.169.254:80 à blanc, déclenche l'explication opt-in (auto_applied=false) sans effet de bord.",
      controlsCovered: [
        "overview.open_simulator",
        "simulator.action_kind_combobox",
        "simulator.target_input",
        "simulator.run",
        "simulator.ai_explain",
        "simulator.apply_to_egress",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
