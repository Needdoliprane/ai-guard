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

    // Add legitimate destination api.github.com:443
    await page.getByTestId("egress-wizard-host-combobox").click();
    await page.getByTestId("egress-wizard-host-combobox-search").fill("api.github.com");
    const ghOpt = page.getByTestId("egress-wizard-host-combobox-option-api.github.com");
    if (await ghOpt.isVisible().catch(() => false)) {
      await ghOpt.click();
    } else {
      await page.getByTestId("egress-wizard-host-combobox-custom").click();
    }
    await page.getByTestId("egress-wizard-add-dest").click();
    await demo.pause(800);

    // Intentionally add Cloud Metadata SSRF host 169.254.169.254:80 to trigger live conflict
    await page.getByTestId("egress-wizard-host-combobox").click();
    await page.getByTestId("egress-wizard-host-combobox-search").fill("169.254.169.254");
    await page.getByTestId("egress-wizard-host-combobox-custom").click();
    await page.getByTestId("egress-wizard-port-input").fill("80");
    await page.getByTestId("egress-wizard-add-dest").click();
    await demo.pause(900);

    // Step 2: Live simulation detects SSRF conflict and blocks Next
    const simConflict = await waitForJsonResponse<{ valid: boolean; conflicts: unknown[] }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("egress-wizard-simulate-btn").click(),
    );
    expect(simConflict.valid).toBe(false);
    await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible();
    await expect(page.getByTestId("egress-wizard-next-btn")).toBeDisabled();
    await demo.pause(1500);
    await demo.captureStep(
      "egress-ssrf-conflict",
      "Détection bloquante d’un hôte SSRF (169.254.169.254)",
      "Le simulateur serveur bloque la validation dès qu’une adresse de métadonnées cloud est ajoutée à la politique.",
    );

    // Opt-in Safe AI Explain & Fix (never auto-applied silently)
    const explainJson = await waitForJsonResponse<{ auto_applied: boolean; server_validation: { valid: boolean } }>(
      page,
      "/api/v1/human/policy/explain",
      () => page.getByTestId("egress-wizard-ai-explain-btn").click(),
    );
    expect(explainJson.auto_applied).toBe(false);
    expect(explainJson.server_validation.valid).toBe(true);
    await expect(page.getByTestId("egress-wizard-ai-proposal")).toBeVisible();
    await demo.pause(1600);
    await demo.captureStep(
      "egress-ai-proposal",
      "Correction assistée (Opt-in, validée côté serveur)",
      "La proposition retire automatiquement l’hôte SSRF dangereux tout en préservant api.github.com:443, sans jamais appliquer sans clic humain.",
    );

    // Explicit human click to apply proposal -> green simulation!
    const reSim = await waitForJsonResponse<{ valid: boolean }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("egress-wizard-apply-ai-btn").click(),
    );
    expect(reSim.valid).toBe(true);
    await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled();
    await demo.pause(1200);

    // Step 3: Human Diff Preview & Commit
    await page.getByTestId("egress-wizard-next-btn").click();
    await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();
    await demo.pause(1200);
    await Promise.all([
      page.waitForResponse((res) => res.url().endsWith("/api/v1/egress/policies/replace") && res.status() === 200),
      page.getByTestId("egress-wizard-confirm-btn").click(),
    ]);
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
    await expect(page.getByText("api.github.com")).toBeVisible();
    await demo.pause(1400);
    await demo.captureStep(
      "egress-rule-active",
      "Politique d’egress appliquée et active",
      "La règle propre api.github.com:443 est persistée côté serveur et visible immédiatement sur le tenant.",
    );

    // Return to Vue d'ensemble -> 1-Click Action Simulator proving real-time SSRF refusal
    await page.getByTestId("nav-overview").click();
    await expect(page.getByTestId("open-action-simulator")).toBeVisible();
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible();
    const targetCombo = page.getByTestId("simulator-target-combobox");
    if (await targetCombo.isVisible().catch(() => false)) {
      await targetCombo.click();
      await page.getByTestId("simulator-target-combobox-search").fill("169.254.169.254:80");
      await page.getByTestId("simulator-target-combobox-custom").click();
    } else {
      await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
    }
    const simDeny = await waitForJsonResponse<{ verdict: string }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("simulator-run-btn").click(),
    );
    expect(simDeny.verdict).toBe("deny");
    await expect(page.getByTestId("simulator-result")).toBeVisible();
    await demo.pause(1500);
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
      "egress_policy_persisted_on_server_and_ssrf_denied",
      "api.github.com remains persisted in server /api/v1/human/egress/policies and SSRF simulation stayed deny without auto-apply",
      async () => ({
        serverHasGithub: inspectBody.includes("api.github.com"),
        uiHasGithub: await page.getByText("api.github.com").first().isVisible().catch(() => false),
        ssrfBlocked: simConflict.valid === false && simDeny.verdict === "deny",
        aiNotAutoApplied: explainJson.auto_applied === false && explainJson.server_validation.valid === true,
      }),
      (v) => v.serverHasGithub && v.uiHasGithub && v.ssrfBlocked && v.aiNotAutoApplied,
    );

    await demo.finish({
      title: "04 — Contrôle d’egress, défense anti-SSRF, correction IA & simulateur 1 clic",
      promise:
        "Création guidée de règles réseau, blocage anti-SSRF avant publication, explication/correction Opt-in validée par le serveur Rust et simulation d’action en 1 clic.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Assistant d’egress en 3 étapes avec simulation serveur bloquante sur 169.254.169.254:80.",
        "Correction assistée Opt-in (`auto_applied: false`) re-validée par le backend avant activation.",
        "Publication persistante sur le tenant Entreprise A (Astérive).",
        "Simulateur 1 clic confirmant le refus immédiat d’une connexion SSRF.",
      ],
    });
  });
});
