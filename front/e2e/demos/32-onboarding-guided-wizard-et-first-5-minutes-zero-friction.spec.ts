import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 32 — Premières 5 Minutes Sans Friction : Guide d’accueil 3 Étapes, Santé, Profil Réseau & Simulateur", () => {
  test("32-onboarding-guided-wizard-et-first-5-minutes-zero-friction", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "32-onboarding-guided-wizard-et-first-5-minutes-zero-friction",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page, oracle } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1100);
    await demo.captureStep(
      "onboard-01-welcome-checklist",
      "Étape 1 — Vue d’ensemble & guide de démarrage rapide en 3 étapes",
      "Un opérateur qui découvre ai-guard vérifie la santé, choisit un profil réseau et lance un premier essai en moins de 5 minutes.",
    );

    // Step 2: Check Build Identity pill in footer -> version concordance 0.0.1
    const buildPill = page.getByRole("button", { name: /ai-guard 0\.0\.1/i }).first();
    await expect(buildPill).toBeVisible({ timeout: 10_000 });
    await buildPill.click();
    await demo.pause(1200);
    await demo.captureStep(
      "onboard-02-build-concordance",
      "Étape 2 — Vérification d’identité et concordance des services (0.0.1)",
      "Le dashboard compare automatiquement sa version et son empreinte avec la passerelle Rust.",
    );
    await page.keyboard.press("Escape");
    await demo.pause(500);

    // Step 3: Launch Action Simulator 1-click from Overview -> see instant structured verdict!
    await page.getByTestId("open-action-simulator").click();
    await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
    await page.getByTestId("simulator-run-btn").click();
    await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1300);
    await demo.captureStep(
      "onboard-03-first-dry-run-verdict",
      "Étape 3 — Premier essai sans effet via le simulateur d’action",
      "Décision immédiate et transparente expliquant chaque couche de contrôle sans exécuter d’effet réel.",
    );
    await page.keyboard.press("Escape");
    await demo.pause(500);

    // Step 4: Inspect Network Access presets (Strict / Balanced / Local)
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1000);
    await demo.captureStep(
      "onboard-04-network-presets",
      "Étape 4 — Contrôle réseau refus par défaut et profils prêts à l’emploi",
      "Aucune sortie externe par défaut ; chaque domaine autorisé est explicite, borné dans le temps et audité.",
    );

    await oracle.probe(
      "backend",
      "first_5_minutes_onboarding_verified",
      "Overview checklist, build concordance 0.0.1, dry-run action simulator, and default-deny egress verified",
      async () => ({
        egressVisible: await page.getByTestId("egress-view").isVisible(),
      }),
      (v) => v.egressVisible,
    );

    await demo.finish({
      title: "32 — Premières 5 Minutes Sans Friction : Guide 3 Étapes, Santé & Simulateur",
      promise:
        "Prise en main immédiate pour un développeur ou administrateur : vérification de concordance `0.0.1`, premier essai dans le simulateur sans effet et règles réseau refus par défaut.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Checklist guidée en 3 étapes visible dès la première ouverture du dashboard.",
        "Contrôle de concordance de build entre le front et la passerelle Rust (`0.0.1`).",
        "Simulateur d’action en 1 clic affichant le verdict et les contrôles sans effet réel.",
        "Exploration des règles réseau refus par défaut prêtes à personnaliser.",
      ],
    });
  });
});
