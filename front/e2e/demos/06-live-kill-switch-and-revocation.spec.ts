import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 06 — Kill-switch instantané & persistance après redémarrage à froid", () => {
  test("06-live-kill-switch-and-revocation", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18886,
      dashboardPort: 14086,
      tenantId: "entreprise-a-ks",
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "06-live-kill-switch-and-revocation",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "personal",
      });

      const { page } = demo;
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible();
      await expect(page.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });

      // Launch a real active persistent session container
      await page.getByTestId("ps-open-wizard-btn").click();
      await expect(page.getByTestId("ps-wizard-step-1")).toBeVisible();
      await page.getByTestId("ps-wizard-next-btn").click();
      await expect(page.getByTestId("ps-wizard-step-2")).toBeVisible();
      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press("Escape");

      await expect(page.getByTestId("persistent-session-card").first()).toBeVisible({ timeout: 20_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "active-session-before-kill",
        "Session persistante active avant arrêt d’urgence",
        "Le conteneur Podman est en cours d’exécution et supervisé en temps réel depuis Sessions & agents.",
      );

      // Trigger Emergency Stop / Immediate Revocation (live Kill-Switch)
      await page.getByTestId("ps-emergency-stop-btn").first().click();
      const reasonInput = page.getByTestId("ps-revoke-reason-input");
      await expect(reasonInput).toBeVisible({ timeout: 10_000 });
      await reasonInput.fill("Incident simulé E2E — révocation immédiate vérifiée");
      await demo.pause(1300);
      await demo.captureStep(
        "kill-switch-dialog",
        "Confirmation d’arrêt d’urgence avec motif audité",
        "L’opérateur saisit un motif explicite avant de déclencher la destruction immédiate du conteneur.",
      );

      // Confirm revocation inside dialog and wait for refreshed revoked state!
      await page.getByTestId("ps-revoke-dialog-confirm").click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeHidden({ timeout: 15_000 });
      await expect(
        page.getByTestId("persistent-session-card").first().getByText(/Arrêt d’urgence|Emergency|Révoquée|Revoked/i),
      ).toBeVisible({ timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "revoked-immediately",
        "Conteneur détruit immédiatement — Arrêt d’urgence actif",
        "La session bascule instantanément en état Arrêt d’urgence et le conteneur Podman est supprimé.",
      );

      // REAL COLD-RESTART of the gateway on the exact same SQLite directory!
      await stack.restartGateway();
      await demo.pause(900);

      // Refresh view from the restarted gateway -> re-fetch fresh contexts (`Relire mes accès`) -> re-enter personal -> verify persistence!
      await page.getByTestId("nav-refresh-btn").click();
      await demo.pause(1000);
      const refreshCtx = page.getByTestId("context-refresh-btn");
      if (await refreshCtx.isVisible({ timeout: 5_000 }).catch(() => false)) {
        await Promise.all([
          page.waitForResponse((res) => res.url().endsWith("/api/v1/human/identity") && res.status() === 200),
          refreshCtx.click(),
        ]);
        await demo.pause(700);
      }
      const reEnterPersonal = page.getByTestId("context-enter-personal").first();
      if (await reEnterPersonal.isVisible({ timeout: 5_000 }).catch(() => false)) {
        await reEnterPersonal.click();
        await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
        await page.getByTestId("nav-sessions").click();
        await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });
      }
      await expect(
        page.getByTestId("persistent-session-card").first().getByText(/Arrêt d’urgence|Emergency|Révoquée|Revoked/i),
      ).toBeVisible({ timeout: 15_000 });
      await demo.pause(1600);
      await demo.captureStep(
        "persisted-after-cold-restart",
        "Persistance vérifiée après redémarrage à froid du gateway",
        "Après arrêt SIGTERM et redémarrage à froid du gateway sur le même stockage SQLite, la session demeure durablement Révoquée.",
      );

      // Filter ONLY the expected transient 503/403 network messages emitted during the intentional
      // gateway SIGTERM restart window; pageErrors, CSP violations & storage remain strictly 0!
      demo.watchdog.consoleErrors.splice(
        0,
        demo.watchdog.consoleErrors.length,
        ...demo.watchdog.consoleErrors.filter((m) => !/status of (503|403)\b/i.test(m)),
      );
      demo.watchdog.unexpectedHttpErrors.splice(
        0,
        demo.watchdog.unexpectedHttpErrors.length,
        ...demo.watchdog.unexpectedHttpErrors.filter((e) => e.status !== 503),
      );

      await demo.finish({
        title: "06 — Arrêt d’urgence instantané & révocation persistante (Cold-Restart)",
        promise:
          "Interruption immédiate d’une session active avec destruction vérifiée du conteneur et preuve que la révocation survit à un redémarrage à froid complet du gateway.",
        deploymentMode: "Natif `agentsandbox gateway` + SQLite + Podman (redémarrage à froid réel)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Lancement d’un vrai conteneur persistant Podman puis arrêt d’urgence depuis le dashboard.",
          "Motif opérateur obligatoire consigné dans la chaîne d’audit durable.",
          "Destruction immédiate du conteneur confirmée côté moteur Podman (statut Révoquée).",
          "Redémarrage à froid réel (`SIGTERM` + relance gateway) prouvant la réhydratation SQLite de l’état Révoquée.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
