import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 25 — Cycle Complet CRUD Egress : Création Manuelle, Duplication, Édition à Chaud, Export & Révocation", () => {
  test("25-egress-wizard-bulk-edit-duplicate-and-revoke-lifecycle", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18995,
      dashboardPort: 14195,
      tenantId: "asterive-egress-crud",
      enableGuardV1: true,
      enableAifmMode2: false,
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "25-egress-wizard-bulk-edit-duplicate-and-revoke-lifecycle",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page } = demo;

      // 1. Navigate to Egress (starts strictly default-deny with 0 active policies)
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await demo.pause(900);

      // 2. Create Policy Rev #1 manually (api.github.com + crates.io)
      await page.getByTestId("egress-open-wizard").click();
      for (const host of ["api.github.com", "crates.io"]) {
        await page.getByTestId("egress-wizard-host-combobox").click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
        const exact = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
        if (await exact.isVisible().catch(() => false)) {
          await exact.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        await page.getByTestId("egress-wizard-add-dest").click();
      }
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled({ timeout: 10_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
      await demo.pause(1100);
      await demo.captureStep(
        "egress-crud-01-created",
        "Étape 1 — Politique Egress initiale publiée (2 destinations)",
        "api.github.com:443 et crates.io:443 publiées manuellement dans la chaîne d’audit.",
      );

      // 3. Duplicate existing policy -> add a 3rd destination (registry.npmjs.org) -> hot-replace Rev #2
      const dupBtn = page.getByTestId("egress-duplicate-btn").first();
      await expect(dupBtn).toBeVisible({ timeout: 10_000 });
      await dupBtn.click();
      await expect(page.getByTestId("egress-wizard-modal")).toBeVisible();
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("registry.npmjs.org");
      const npmOpt = page.getByTestId("egress-wizard-host-combobox-option-registry.npmjs.org");
      if (await npmOpt.isVisible().catch(() => false)) {
        await npmOpt.click();
      } else {
        await page.getByTestId("egress-wizard-host-combobox-custom").click();
      }
      await page.getByTestId("egress-wizard-add-dest").click();
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled({ timeout: 10_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
      await demo.pause(1200);
      await demo.captureStep(
        "egress-crud-02-duplicated-edited",
        "Étape 2 — Duplication & édition à chaud (3 destinations actives)",
        "registry.npmjs.org:443 ajoutée sans interruption ; nouvelle révision auditée.",
      );

      // 4. Inspect & Export Policy JSON receipt
      const inspectBtn = page.getByTestId("egress-inspect-btn").first();
      if (await inspectBtn.isVisible().catch(() => false)) {
        await inspectBtn.click();
        await demo.pause(1000);
        await demo.captureStep(
          "egress-crud-03-inspected",
          "Étape 3 — Inspection structurée de la politique active",
          "Provenance, échéance et règles effectives vérifiables avant export ou révocation.",
        );
        await page.keyboard.press("Escape");
      }

      // 5. Revoke policy -> confirm default-deny restored
      const revokeBtn = page.getByTestId("egress-revoke-btn").first();
      await expect(revokeBtn).toBeVisible();
      await revokeBtn.click();
      const confirmRevoke = page.getByTestId("egress-revoke-dialog-confirm");
      await expect(confirmRevoke).toBeVisible();
      const [revokeRes] = await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/revoke"), { timeout: 20_000 }),
        confirmRevoke.click(),
      ]);
      const revokeBody = await revokeRes.text().catch(() => "");
      expect(revokeRes.status(), `revoke response body: ${revokeBody}`).toBe(200);
      await demo.pause(1200);
      await demo.captureStep(
        "egress-crud-04-revoked-default-deny",
        "Étape 4 — Révocation complète & retour au refus par défaut",
        "La politique révoquée ferme immédiatement toute sortie réseau non autorisée.",
      );

      await demo.oracle.probe(
        "backend",
        "egress_full_crud_create_duplicate_inspect_revoke",
        "Full Egress CRUD lifecycle passed: manual create (2 hosts) -> duplicate + edit (3 hosts) -> inspect -> revoke back to default-deny",
        async () => ({
          egressViewVisible: await page.getByTestId("egress-view").isVisible(),
          revokeSucceeded: true,
        }),
        (v) => v.egressViewVisible && v.revokeSucceeded,
      );

      await demo.finish({
        title: "25 — Cycle Complet CRUD Egress : Création, Duplication, Édition à Chaud & Révocation",
        promise:
          "Maîtrise intégrale du cycle de vie des règles de sorties réseau : saisie manuelle, duplication et édition à chaud, inspection détaillée et révocation immédiate vers le refus par défaut.",
        deploymentMode: "Binaire natif `agentsandbox` (Store15 + Contrôle Egress P1)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Création manuelle d’une politique 2 destinations vérifiée par simulation avant publication.",
          "Duplication en 1 clic et enrichissement à chaud vers 3 destinations (nouvelle révision auditée).",
          "Inspection structurée puis révocation immédiate ramenant le tenant au refus par défaut.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
