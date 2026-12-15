import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

test.describe("Demo 04 — Contrôle d’egress, blocage SSRF, correction IA & simulateur 1 clic", () => {
  test("04-egress-control-and-simulator", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "04-egress-control-and-simulator",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible();
    await demo.pause(1200);

    // Open Egress Policy Wizard
    await page.getByTestId("egress-open-wizard").click();
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();
    await demo.pause(1000);

    // Zero-Cheat Manual Configuration: add 16 real Enterprise destinations BY HAND one by one
    // (zero preset click, zero bulk import!)
    const manualEnterpriseHosts = [
      "api.github.com",
      "github.com",
      "raw.githubusercontent.com",
      "ghcr.io",
      "registry-1.docker.io",
      "crates.io",
      "static.crates.io",
      "docs.rs",
      "registry.npmjs.org",
      "pypi.org",
      "files.pythonhosted.org",
      "proxy.golang.org",
      "api.openai.com",
      "api.anthropic.com",
      "api.typesafe.ai",
      "huggingface.co",
    ];
    for (const host of manualEnterpriseHosts) {
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
      const exactOpt = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
      if (await exactOpt.isVisible().catch(() => false)) {
        await exactOpt.click();
      } else {
        await page.getByTestId("egress-wizard-host-combobox-custom").click();
      }
      await page.getByTestId("egress-wizard-add-dest").click();
    }
    await expect(page.getByText("16 / 16")).toBeVisible({ timeout: 10_000 });
    await demo.pause(1500);
    await demo.captureStep(
      "egress-manual-16-rules",
      "Configuration manuelle de 16 règles réseau d’entreprise (zéro triche)",
      "Les 16 destinations légitimes (GitHub, registres Rust/npm/Python/Go/Docker, APIs IA) sont saisies une par une à la main dans l’assistant.",
    );

    // Intentionally add 2 SSRF / RFC1918 traps BY HAND -> 18 total entries to trigger live conflict
    for (const [trapHost, trapPort] of [
      ["169.254.169.254", "80"],
      ["10.0.0.5", "443"],
    ] as const) {
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill(trapHost);
      await page.getByTestId("egress-wizard-host-combobox-custom").click();
      await page.getByTestId("egress-wizard-port-input").fill(trapPort);
      await page.getByTestId("egress-wizard-add-dest").click();
    }
    await expect(page.getByText("18 / 18")).toBeVisible({ timeout: 10_000 });
    await demo.pause(1200);

    // Step 2: Live simulation detects SSRF + RFC1918 conflicts and blocks Next
    const simConflict = await waitForJsonResponse<{ valid: boolean; conflicts: unknown[] }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("egress-wizard-simulate-btn").click(),
    );
    expect(simConflict.valid).toBe(false);
    expect(simConflict.conflicts.length).toBeGreaterThanOrEqual(2);
    await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible();
    await expect(page.getByTestId("egress-wizard-next-btn")).toBeDisabled();
    await demo.pause(1800);
    await demo.captureStep(
      "egress-ssrf-conflict",
      "Détection bloquante de 2 pièges SSRF / RFC1918 sur 18 règles",
      "Le simulateur serveur bloque la validation dès que 169.254.169.254:80 et 10.0.0.5:443 sont ajoutés à la politique manuelle.",
    );

    // Opt-in Safe AI Explain & Fix (never auto-applied silently)
    const explainJson = await waitForJsonResponse<{
      auto_applied: boolean;
      server_validation: { valid: boolean };
      proposed_destinations: { host: string; port: number }[];
    }>(
      page,
      "/api/v1/human/policy/explain",
      () => page.getByTestId("egress-wizard-ai-explain-btn").click(),
    );
    expect(explainJson.auto_applied).toBe(false);
    expect(explainJson.server_validation.valid).toBe(true);
    expect(explainJson.proposed_destinations.length).toBe(16);
    await expect(page.getByTestId("egress-wizard-ai-proposal")).toBeVisible();
    await demo.pause(1800);
    await demo.captureStep(
      "egress-ai-proposal",
      "Correction assistée IA (Opt-in, validée côté serveur)",
      "L’assistant retire les 2 hôtes SSRF/RFC1918 tout en préservant les 16 destinations saisies à la main, sans jamais appliquer sans clic humain.",
    );

    // Explicit human click to apply proposal -> green simulation on 16 hosts!
    const reSim = await waitForJsonResponse<{ valid: boolean }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("egress-wizard-apply-ai-btn").click(),
    );
    expect(reSim.valid).toBe(true);
    await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled();
    await demo.pause(1500);

    // Step 3: Human Diff Preview & Commit
    await page.getByTestId("egress-wizard-next-btn").click();
    await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();
    await demo.pause(1500);
    await Promise.all([
      page.waitForResponse((res) => res.url().endsWith("/api/v1/egress/policies/replace") && res.status() === 200),
      page.getByTestId("egress-wizard-confirm-btn").click(),
    ]);
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
    await expect(page.getByText("api.github.com")).toBeVisible();
    await demo.pause(1600);
    await demo.captureStep(
      "egress-rule-active",
      "Politique d’egress 16 règles publiée et active",
      "Les 16 règles saisies à la main sont persistées côté serveur et visibles immédiatement sur le tenant Astérive.",
    );

    // Return to Vue d'ensemble -> 1-Click Action Simulator proving BOTH allow (api.github.com:443) AND deny (169.254.169.254:80)
    await page.getByTestId("nav-overview").click();
    await expect(page.getByTestId("open-action-simulator")).toBeVisible();
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible();
    const selectSimulatorTarget = async (target: string) => {
      const targetCombo = page.getByTestId("simulator-target-combobox");
      if (await targetCombo.isVisible().catch(() => false)) {
        await targetCombo.click();
        await page.getByTestId("simulator-target-combobox-search").fill(target);
        const exactOpt = page.getByTestId(`simulator-target-combobox-option-${target}`);
        if (await exactOpt.isVisible().catch(() => false)) {
          await exactOpt.click();
        } else {
          await page.getByTestId("simulator-target-combobox-custom").click();
        }
      } else {
        await page.getByTestId("simulator-target-input").fill(target);
      }
    };

    await selectSimulatorTarget("api.github.com:443");
    const simAllow = await waitForJsonResponse<{ verdict: string }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("simulator-run-btn").click(),
    );
    expect(simAllow.verdict).toBe("allow");
    await expect(page.getByTestId("simulator-result")).toBeVisible();
    await demo.pause(1500);
    await demo.captureStep(
      "action-simulator-allow",
      "Simulateur d’action 1 clic — Autorisation vérifiée (api.github.com:443)",
      "Test à blanc sans effet confirmant que la destination légitime configurée à la main est autorisée.",
    );

    await selectSimulatorTarget("169.254.169.254:80");
    const simDeny = await waitForJsonResponse<{ verdict: string }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("simulator-run-btn").click(),
    );
    expect(simDeny.verdict).toBe("deny");
    await expect(page.getByTestId("simulator-result")).toBeVisible();
    await demo.pause(1600);
    await demo.captureStep(
      "action-simulator-ssrf-deny",
      "Simulateur d’action 1 clic — Refus SSRF temps réel",
      "Test à blanc sans effet confirmant le blocage immédiat de 169.254.169.254:80.",
    );
    await page.keyboard.press("Escape");

    // Oracle 2 — navigate back to Accès réseau, capturing live server /api/v1/human/egress/policies JSON
    const policiesPayload = await waitForJsonResponse<unknown>(
      page,
      "/api/v1/human/egress/policies",
      () => page.getByTestId("nav-egress").click(),
    );
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("api.github.com").first()).toBeVisible({ timeout: 10_000 });
    const inspectBody = JSON.stringify(policiesPayload);
    await demo.oracle.probe(
      "backend",
      "egress_policy_16_manual_rules_persisted_and_ssrf_denied",
      "All 16 manually entered hosts persisted in server /api/v1/human/egress/policies, api.github.com allowed, SSRF denied without auto-apply",
      async () => ({
        persistedCount: manualEnterpriseHosts.filter((h) => inspectBody.includes(h)).length,
        expectedCount: manualEnterpriseHosts.length,
        uiHasGithub: await page.getByText("api.github.com").first().isVisible().catch(() => false),
        allowVerified: simAllow.verdict === "allow",
        ssrfBlocked: simConflict.valid === false && simDeny.verdict === "deny",
        aiNotAutoApplied: explainJson.auto_applied === false && explainJson.server_validation.valid === true,
      }),
      (v) =>
        v.persistedCount === v.expectedCount &&
        v.uiHasGithub &&
        v.allowVerified &&
        v.ssrfBlocked &&
        v.aiNotAutoApplied,
    );

    await demo.finish({
      title: "04 — Contrôle d’egress manuel (16 règles), défense anti-SSRF, correction IA & simulateur 1 clic",
      promise:
        "Configuration manuelle de 16 règles réseau à l’écran (zéro import triché), blocage anti-SSRF/RFC1918 avant publication, correction IA Opt-in validée côté Rust et simulateur 1 clic (autorisation & refus).",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "16 destinations d’entreprise saisies une par une à la main dans l’assistant (zéro preset, zéro import caché).",
        "Simulation serveur bloquante sur 2 hôtes pièges (169.254.169.254:80 et 10.0.0.5:443).",
        "Correction assistée Opt-in (`auto_applied: false`) conservant les 16 hôtes légitimes, appliquée sur clic humain.",
        "Simulateur 1 clic prouvant en direct `allow` sur api.github.com:443 et `deny` sur 169.254.169.254:80.",
      ],
    });
  });
});
