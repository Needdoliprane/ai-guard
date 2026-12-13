import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

test.describe("Palier 2 — Intermédiaire : Profil Développement IA, conflit SSRF, correction IA réelle (OpenAI) & Validations", () => {
  test("level-2-intermediaire-ssrf-ai-fix-and-approvals", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18892,
      dashboardPort: 14092,
      tenantId: "asterive-l2",
      enableOpenAiAssistant: true,
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "level-2-intermediaire-ssrf-ai-fix-and-approvals",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });

      const { page } = demo;
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible();
      await expect(page.getByTestId("egress-empty-starters")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "egress-starter-gallery",
        "Galerie de profils de démarrage en 1 clic",
        "Sur un espace neuf, 3 cartes de démarrage (Strict, Équilibré, Développement IA) éliminent tout vide mort.",
      );

      // Click 1-click "Développement IA (8 hôtes)" starter card -> opens Wizard pre-populated!
      await page.getByTestId("egress-starter-ai_dev").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();
      await demo.pause(900);

      // Intentionally inject forbidden Cloud Metadata SSRF host 169.254.169.254:80
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("169.254.169.254");
      await page.getByTestId("egress-wizard-host-combobox-custom").click();
      await page.getByTestId("egress-wizard-port-input").fill("80");
      await page.getByTestId("egress-wizard-add-dest").click();
      await demo.pause(900);

      // Live server simulation catches SSRF and blocks progression
      const simBad = await waitForJsonResponse<{ valid: boolean; conflicts: unknown[] }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("egress-wizard-simulate-btn").click(),
      );
      expect(simBad.valid).toBe(false);
      await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeDisabled();
      await demo.pause(1200);
      await demo.captureStep(
        "ssrf-blocked",
        "Conflit SSRF bloquant sur 169.254.169.254:80",
        "Les 8 domaines IA sont conservés mais la cible de métadonnées cloud bloque la publication avant effet.",
      );

      // Opt-in AI Explain & Fix (real OpenAI gpt-4o-mini loaded in RAM from .env, never auto-applied!)
      const explain = await waitForJsonResponse<{
        auto_applied: boolean;
        server_validation: { valid: boolean };
        proposed_destinations: { host: string; port: number }[];
      }>(
        page,
        "/api/v1/human/policy/explain",
        () => page.getByTestId("egress-wizard-ai-explain-btn").click(),
      );
      expect(explain.auto_applied).toBe(false);
      expect(explain.server_validation.valid).toBe(true);
      expect(explain.proposed_destinations.some((d) => d.host === "169.254.169.254")).toBe(false);
      await expect(page.getByTestId("egress-wizard-ai-proposal")).toBeVisible();
      await demo.pause(1400);
      await demo.captureStep(
        "openai-optin-proposal",
        "Correction assistée par IA (Opt-in, validée par le serveur)",
        "L’assistant retire 169.254.169.254:80, préserve les 8 hôtes IA légitimes et attend le clic humain explicite.",
      );

      // Human clicks Apply -> re-simulation turns GREEN -> Commit!
      const reSim = await waitForJsonResponse<{ valid: boolean }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("egress-wizard-apply-ai-btn").click(),
      );
      expect(reSim.valid).toBe(true);
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled();
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible();
      await demo.pause(1100);

      // Exercise live destination search + 1-click JSON export
      await page.getByTestId("egress-dest-search").fill("anthropic");
      await demo.pause(800);
      await expect(page.getByTestId("egress-dest-pill")).toHaveCount(1);
      await demo.captureStep(
        "egress-search-and-export",
        "Filtrage temps réel & export JSON zéro-secret",
        "La barre de recherche isole immédiatement api.anthropic.com:443 parmi les 8 hôtes actifs.",
      );
      await page.getByTestId("egress-dest-search").fill("");
      await page.getByTestId("egress-export-btn").first().click();
      await demo.pause(700);

      // Visit Approvals view to showcase the new 3-step human approval cycle + 1-click simulator CTA
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approvals-view")).toBeVisible();
      await demo.pause(1100);
      await demo.captureStep(
        "approvals-workflow-guide",
        "Cycle de validation humaine & action rapide",
        "La vue Validations guide immédiatement l’opérateur sans écran vide grâce au triptyque et au bouton de simulation.",
      );

      await demo.oracle.probe(
        "backend",
        "level2_ssrf_blocked_openai_optin_and_8_hosts_persisted",
        "SSRF blocked (valid=false), OpenAI fix auto_applied=false & server-valid, 8 clean hosts active",
        () => ({
          ssrfBlocked: simBad.valid === false,
          aiOptIn: explain.auto_applied === false && explain.server_validation.valid === true,
          reSimValid: reSim.valid === true,
          cleanHostCount: explain.proposed_destinations.length,
        }),
        (v) => v.ssrfBlocked && v.aiOptIn && v.reSimValid && v.cleanHostCount === 8,
      );

      await demo.finish({
        title: "Palier 2 (Intermédiaire) — Profil Développement IA, blocage SSRF, correction IA réelle & validations",
        promise:
          "Combiner profils prêts à l’emploi, détection anti-SSRF bloquante, correction assistée Opt-in (OpenAI gpt-4o-mini) re-validée par Rust, filtrage/export et cycle de validation humaine.",
        deploymentMode: "Natif `agentsandbox gateway` + SQLite + Assistant IA OpenAI (`gpt-4o-mini` en RAM)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Démarrage en 1 clic sur le profil Développement IA (8 hôtes HTTPS).",
          "Blocage serveur déterministe sur 169.254.169.254:80 puis proposition Opt-in (`auto_applied: false`) via OpenAI `gpt-4o-mini`.",
          "Filtrage instantané des destinations et export JSON portable zéro-secret.",
          "Vue Validations enrichie sans vide mort avec accès direct au simulateur.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
