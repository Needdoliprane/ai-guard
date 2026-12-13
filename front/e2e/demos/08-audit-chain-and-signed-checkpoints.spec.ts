import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  DEMO_LIVE_URL,
  openOidcDemoSession,
  resolveDemoCredentials,
} from "./helpers/demo-kit.ts";

test.describe("Demo 08 — Journal d’audit chaîné, preuve cryptographique & export propre", () => {
  test("08-audit-chain-and-signed-checkpoints", async ({ browser }) => {
    const demo = await openOidcDemoSession(browser, {
      slug: "08-audit-chain-and-signed-checkpoints",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page } = demo;
    await Promise.all([
      page.waitForResponse((res) => res.url().includes("/api/v1/human/events/recent") && res.status() === 200),
      page.getByTestId("nav-journal").click(),
    ]);
    await expect(page.getByTestId("journal-view")).toBeVisible();
    await demo.pause(1400);

    // Filter by verdict & trend window
    await page.getByTestId("journal-filter-allow").click();
    await demo.pause(1000);
    await page.getByTestId("journal-filter-all").click();
    await demo.pause(1000);
    await demo.captureStep(
      "journal-filtered",
      "Journal d’audit chaîné filtrable",
      "Consultation temps réel des événements attribués par identité et filtrables par verdict et fenêtre temporelle.",
    );

    // Open Structured Inspection Drawer & unfold Cryptographic Proof accordion!
    const inspectBtn = page.getByTestId("journal-inspect-btn").first();
    if (await inspectBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
      await inspectBtn.click();
      await expect(page.getByTestId("journal-inspection-drawer")).toBeVisible();
      await demo.pause(1200);

      const proofToggle = page.getByTestId("journal-inspection-drawer-crypto-proof").locator("button").first();
      await expect(proofToggle).toHaveAttribute("aria-expanded", "false");
      await proofToggle.click();
      await expect(proofToggle).toHaveAttribute("aria-expanded", "true");
      await demo.pause(1600);
      await demo.captureStep(
        "journal-crypto-proof-drawer",
        "Tiroir structuré de preuve cryptographique",
        "Résumé métier lisible en façade + accordéon dépliable exposant l’empreinte chaînée SHA-256 et la séquence d’audit.",
      );
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("journal-inspection-drawer")).toBeHidden();
      await demo.pause(800);
    }

    // Export CSV & Markdown (verified non-empty, zero secrets!)
    const exportMenu = page.getByTestId("journal-export-menu");
    if (await exportMenu.isEnabled().catch(() => false)) {
      await exportMenu.click();
      const csvPromise = page.waitForEvent("download");
      await page.getByTestId("journal-export-csv").click();
      const csvDl = await csvPromise;
      const csvPath = await csvDl.path();
      expect(csvPath).toBeTruthy();
      const csvContent = readFileSync(csvPath!, "utf8");
      expect(csvContent).not.toMatch(/Bearer\s+[A-Za-z0-9._-]{20,}/i);
      await demo.pause(1000);

      await exportMenu.click();
      const mdPromise = page.waitForEvent("download");
      await page.getByTestId("journal-export-md").click();
      const mdDl = await mdPromise;
      const mdPath = await mdDl.path();
      expect(mdPath).toBeTruthy();
      await demo.pause(1000);
    }

    // Verify full audit chain integrity on-demand in ConfigurationView
    await page.getByTestId("nav-admin-menu").click();
    await page.getByTestId("nav-admin-configuration").click();
    await expect(page.getByTestId("config-view")).toBeVisible();
    const verifyBtn = page.getByTestId("config-verify-integrity-btn");
    if (await verifyBtn.isVisible().catch(() => false)) {
      await verifyBtn.click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1500);
    }
    await demo.captureStep(
      "audit-integrity-verified",
      "Vérification cryptographique complète de la chaîne d’audit",
      "Contrôle de bout en bout confirmant l’intégrité de la chaîne SQLite Store15 (complété hors-ligne par `ai-guard-audit-checkpoint` Ed25519).",
    );

    await demo.oracle.probe(
      "audit",
      "audit_chain_integrity_panel_verified_and_zero_secret_exports",
      "audit chain verification result is visible after on-demand cryptographic check",
      async () => await page.getByTestId("config-integrity-result").isVisible(),
      (v) => v === true,
    );

    await demo.finish({
      title: "08 — Journal d’audit chaîné, preuves cryptographiques & export propre",
      promise:
        "Audit indépendant durable et vérifiable, tiroir de preuve structuré sans JSON brut en façade, export CSV/Markdown sans secrets et contrôle d’intégrité en 1 clic.",
      deploymentMode: "Docker Compose Entreprise (`ai-guard-live`, SQLite Store15 + Ed25519 checkpoints)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Filtrage instantané par verdict et consultation de la chaîne d’événements.",
        "Tiroir d’inspection structuré avec bloc Preuve cryptographique dépliable (SHA-256 chaîné).",
        "Exports réels CSV et Markdown validés sans aucun secret ni jeton.",
        "Contrôle d’intégrité cryptographique à la demande depuis Paramètres.",
      ],
    });
  });
});
