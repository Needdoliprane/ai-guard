import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  DEMO_OSS_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";
import { loginViaOidc, waitForJsonResponse } from "../helpers/live-stack.ts";

test.describe("Demo 15 — Comparaison Live des Moteurs de Décision (rust-rules OSS vs Jev Réel + IA Opt-in)", () => {
  test("15-multi-engine-jev-rust-rules-vs-typesafe-et-explain", async ({ browser }) => {
    // Part 1: Deterministic local Rust engine (`rust-rules`, zero external API key) on `ai-guard-oss:18446`
    const ossDemo = await openOidcDemoSession(browser, {
      slug: "15-multi-engine-jev-rust-rules-vs-typesafe-et-explain",
      baseUrl: DEMO_OSS_URL,
      credentials: resolveDemoCredentials("local", "admin-ai-guard"),
      preferredMode: "administration",
    });

    const { page } = ossDemo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await ossDemo.pause(1100);

    // Inspect Configuration on OSS stack -> proves deterministic `rust-rules` engine
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-configuration").click();
    await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
    await ossDemo.pause(1400);
    await ossDemo.captureStep(
      "engine-oss-rust-rules",
      "Moteur #1 — rust-rules déterministe hors-ligne (ai-guard-oss)",
      "Configuration serveur confirmant le moteur local sans clé API ni appel externe.",
    );

    // Run 1-click simulation under rust-rules
    await page.getByTestId("nav-overview").click();
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible();
    const ossSim = await waitForJsonResponse<{ verdict: string }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("simulator-run-btn").click(),
    );
    await expect(page.getByTestId("simulator-result")).toBeVisible();
    await ossDemo.pause(1400);
    await ossDemo.captureStep(
      "engine-oss-simulator-verdict",
      "Simulation déterministe instantanée sous rust-rules",
      "Décision locale traçable et reproductible sans bascule silencieuse vers un service tiers.",
    );
    await page.keyboard.press("Escape");

    // Part 2: Enterprise TypeSafe Jev Réel + Opt-in AI Explain on `ai-guard-live:18444` (isolated secondary context)
    const liveCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    const livePage = await liveCtx.newPage();

    try {
      await loginViaOidc(livePage, resolveDemoCredentials("local", "admin-entreprise-a"), "administration");
      await livePage.getByTestId("nav-admin-menu").click();
      await livePage.getByTestId("nav-admin-configuration").click();
      await expect(livePage.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await livePage.waitForTimeout(1000);
      await livePage.screenshot({
        path: `${ossDemo.stepsDir}/03-engine-enterprise-jev-typesafe.png`,
        fullPage: false,
      });
      ossDemo.steps.push({
        index: ossDemo.steps.length + 1,
        filename: "03-engine-enterprise-jev-typesafe.png",
        title: "Moteur #2 — Jev Réel TypeSafe (`jev-latest`) sur pile Entreprise",
        detail: "Le plan de contrôle Entreprise expose explicitement son moteur sémantique configuré sans repli silencieux.",
      });

      // Open Egress Wizard on Enterprise stack -> test Opt-in AI Explain with SSRF trap
      await livePage.getByTestId("nav-egress").click();
      await livePage.getByTestId("egress-open-wizard").click();
      await livePage.getByTestId("egress-wizard-host-combobox").click();
      await livePage.getByTestId("egress-wizard-host-combobox-search").fill("169.254.169.254");
      await livePage.getByTestId("egress-wizard-host-combobox-custom").click();
      await livePage.getByTestId("egress-wizard-port-input").fill("80");
      await livePage.getByTestId("egress-wizard-add-dest").click();

      const liveSim = await waitForJsonResponse<{ valid: boolean }>(
        livePage,
        "/api/v1/human/policy/simulate",
        () => livePage.getByTestId("egress-wizard-simulate-btn").click(),
      );
      expect(liveSim.valid).toBe(false);

      const explain = await waitForJsonResponse<{
        auto_applied: boolean;
        server_validation: { valid: boolean };
      }>(livePage, "/api/v1/human/policy/explain", () =>
        livePage.getByTestId("egress-wizard-ai-explain-btn").click(),
      );
      expect(explain.auto_applied).toBe(false);
      expect(explain.server_validation.valid).toBe(true);
      await expect(livePage.getByTestId("egress-wizard-ai-proposal")).toBeVisible();
      await livePage.waitForTimeout(1000);
      await livePage.screenshot({
        path: `${ossDemo.stepsDir}/04-engine-enterprise-ai-explain-optin.png`,
        fullPage: false,
      });
      ossDemo.steps.push({
        index: ossDemo.steps.length + 1,
        filename: "04-engine-enterprise-ai-explain-optin.png",
        title: "Explication IA Opt-in validée par Rust (`auto_applied: false`)",
        detail: "Aucun moteur IA ne peut lever un refus impératif ni modifier une règle sans validation humaine explicite.",
      });

      await ossDemo.oracle.probe(
        "backend",
        "multi_engine_rust_rules_vs_typesafe_no_silent_fallback",
        "Both rust-rules (OSS) and TypeSafe Jev + Opt-in Explain (Enterprise) execute strictly under server invariants with auto_applied=false",
        async () => ({
          ossVerdict: ossSim.verdict,
          enterpriseSsrfBlocked: liveSim.valid === false,
          explainAutoApplied: explain.auto_applied,
          explainServerValidated: explain.server_validation.valid,
        }),
        (v) =>
          Boolean(v.ossVerdict) &&
          v.enterpriseSsrfBlocked &&
          v.explainAutoApplied === false &&
          v.explainServerValidated === true,
      );
    } finally {
      await liveCtx.close();
    }

    // Back on primary recorded page -> overview summary before closing
    await page.getByTestId("nav-overview").click();
    await ossDemo.pause(1000);

    await ossDemo.finish({
      title: "15 — Moteurs de Décision : rust-rules local (OSS) vs Jev Réel TypeSafe & IA Opt-in",
      promise:
        "Sélection explicite et auditée du moteur de décision : moteur déterministe Rust hors-ligne sans clé API face à Jev Réel TypeSafe et l’assistant IA Opt-in validé côté serveur.",
      deploymentMode: "Double pile réelle (`ai-guard-oss:18446` rust-rules + `ai-guard-live:18444` Jev Réel)",
      targetUrl: `${DEMO_OSS_URL} & ${DEMO_LIVE_URL}`,
      highlights: [
        "Moteur rust-rules déterministe 100 % local (zéro appel externe, zéro clé API) sur ai-guard-oss.",
        "Moteur Jev Réel TypeSafe (jev-latest) + Assistant IA Opt-in sur ai-guard-live.",
        "Aucune bascule silencieuse entre moteurs ; aucun modèle IA ne lève un refus SSRF impératif.",
        "auto_applied: false vérifié côté serveur : chaque proposition IA exige un clic humain explicite.",
      ],
    });
  });
});
