import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

test.describe("Demo 22 — Palette de Commandes (Cmd+K), Raccourcis Clavier & Workflows Rapides Opérateur", () => {
  test("22-command-palette-keyboard-workflows-et-navigation-rapide", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "22-command-palette-keyboard-workflows-et-navigation-rapide",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await demo.pause(900);

    // 1. Open Command Palette (Cmd+K / header trigger) and search live
    await page.getByTestId("header-palette-btn").click();
    const palette = page.getByTestId("command-palette-modal");
    await expect(palette).toBeVisible();
    const search = page.getByTestId("palette-search-input");
    await search.fill("Accès réseau");
    await demo.pause(1100);
    await demo.captureStep(
      "palette-search-egress",
      "Palette de commandes Cmd+K — Recherche instantanée",
      "Accès clavier rapide aux vues, diagnostics, simulateur et actions sans quitter le clavier.",
    );
    await palette.getByRole("button", { name: /Accès réseau|Network Access/i }).first().click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1000);

    // 2. Toggle Obsidian Dark mode & open palette again via keyboard shortcut
    await page.getByTestId("header-theme-toggle").click();
    await demo.pause(700);
    await page.keyboard.press("ControlOrMeta+k");
    await expect(palette).toBeVisible();
    await search.fill("Journal");
    await demo.pause(1100);
    await demo.captureStep(
      "palette-dark-obsidian-journal",
      "Palette Cmd+K en Mode Sombre Obsidian — Saut vers le Journal",
      "Contraste WCAG AA vérifié et navigation instantanée vers le journal d’audit temps réel.",
    );
    await palette.getByRole("button", { name: /Journal|Activity Log/i }).first().click();
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
    await demo.pause(1000);

    // 3. Return to Overview via nav & launch Action Simulator in 1 click -> Escape cleanly
    await page.getByTestId("nav-overview").click();
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
    await page.getByTestId("open-action-simulator").click();
    const sim = await waitForJsonResponse<{ verdict: string }>(
      page,
      "/api/v1/human/policy/simulate",
      () => page.getByTestId("simulator-run-btn").click(),
    );
    await demo.pause(1100);
    await demo.captureStep(
      "quick-simulator-dark",
      "Simulateur d’action en 1 clic — Verdict serveur en direct",
      "Évaluation temps réel contre la politique active sans effet de bord avant fermeture Échap.",
    );
    await page.keyboard.press("Escape");

    // Restore light theme cleanly
    await page.getByTestId("header-theme-toggle").click();
    await demo.pause(600);

    await demo.oracle.probe(
      "backend",
      "command_palette_keyboard_and_simulator_verified",
      "Command palette opened via click and Cmd/Ctrl+K, jumped to Egress & Journal, and live policy simulator returned a server verdict",
      async () => ({
        simulatorVerdict: sim.verdict,
        paletteClosed: await palette.isHidden(),
        overviewVisible: await page.getByTestId("overview-kpi-grid").isVisible(),
      }),
      (v) => Boolean(v.simulatorVerdict) && v.paletteClosed && v.overviewVisible,
    );

    await demo.finish({
      title: "22 — Palette de Commandes (Cmd+K), Raccourcis Clavier & Workflows Rapides Opérateur",
      promise:
        "Productivité opérateur sans souris : recherche instantanée Cmd+K en Clair et Mode Sombre Obsidian, sauts entre vues et simulation de politique en 1 clic.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SSO + TLS + Jev Réel)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Ouverture de la palette de commandes par clic et par raccourci clavier Cmd+K / Ctrl+K.",
        "Filtrage en direct vers Accès réseau et Journal d’activité en Clair et Mode Sombre Obsidian.",
        "Exécution du simulateur d’action en direct contre la passerelle Rust puis fermeture propre Échap.",
      ],
    });
  });
});
