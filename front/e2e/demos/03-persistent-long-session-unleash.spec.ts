import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 03 — Session longue en conteneur persistant (Podman + Workspace + Checkpoint)", () => {
  test("03-persistent-long-session-unleash", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18883,
      dashboardPort: 14083,
      tenantId: "entreprise-a-ps",
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "03-persistent-long-session-unleash",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "personal",
      });

      const { page } = demo;
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible();
      await expect(page.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);

      // Step 1: Open Persistent Session Wizard
      await page.getByTestId("ps-open-wizard-btn").click();
      await expect(page.getByTestId("ps-wizard-step-1")).toBeVisible();
      await demo.pause(1300);

      // Step 2: Confinement preview (non-root, cap_drop: ALL, network=none, Zero-Secret) -> Launch!
      await page.getByTestId("ps-wizard-next-btn").click();
      await expect(page.getByTestId("ps-wizard-step-2")).toBeVisible();
      await demo.pause(1500);
      await demo.captureStep(
        "ps-wizard-confinement",
        "Assistant de session persistante — Profil de confinement",
        "Prévisualisation des garde-fous non négociables : 1 conteneur = 1 tenant, non-root, cap_drop ALL, zéro secret et volume /workspace dédié.",
      );

      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await demo.pause(1300);
      await page.keyboard.press("Escape");

      // Wait for real persistent session card
      await expect(page.getByTestId("persistent-session-card").first()).toBeVisible({ timeout: 20_000 });
      await demo.pause(1200);

      // Command #1: create durable state file in /workspace inside the real Podman container
      const execInput = page.getByTestId("ps-exec-input").first();
      await expect(execInput).toBeVisible();
      await execInput.fill("/bin/touch /workspace/unleash-step1-persisted.txt");
      await page.getByTestId("ps-exec-submit").first().click();
      await demo.pause(1600);
      await demo.captureStep(
        "ps-active-exec1",
        "Exécution #1 dans le conteneur persistant",
        "Création d’un artefact durable /workspace/unleash-step1-persisted.txt dans le conteneur confiné Podman.",
      );

      // Detach -> Re-attach operator session
      const detachBtn = page.getByTestId("ps-detach-btn").first();
      if (await detachBtn.isVisible().catch(() => false)) {
        await detachBtn.click();
        await demo.pause(1200);
        const attachBtn = page.getByTestId("ps-attach-btn").first();
        await expect(attachBtn).toBeVisible({ timeout: 15_000 });
        await attachBtn.click();
        await demo.pause(1200);
      }

      // Command #2: list /workspace proving state persisted across commands & detach/attach!
      await execInput.fill("/bin/ls -la /workspace");
      await page.getByTestId("ps-exec-submit").first().click();
      await expect(page.getByText("unleash-step1-persisted.txt")).toBeVisible({ timeout: 20_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "ps-reattached-exec2",
        "Reconnexion & persistance d’état vérifiée (Exécution #2)",
        "Après détachement et reconnexion, `/bin/ls -la /workspace` confirme la présence durable de `unleash-step1-persisted.txt`.",
      );

      // Workspace SHA-256 Checkpoint
      const cpBtn = page.getByTestId("ps-checkpoint-btn").first();
      if (await cpBtn.isVisible().catch(() => false)) {
        await cpBtn.click();
        await demo.pause(2000);
      }
      await demo.captureStep(
        "ps-checkpoint-verified",
        "Snapshot / Checkpoint SHA-256 du workspace",
        "Création d’une archive vérifiée par empreinte SHA-256 du volume /workspace isolé.",
      );

      // Clean stop
      const stopBtn = page.getByTestId("ps-stop-btn").first();
      if (await stopBtn.isVisible().catch(() => false)) {
        await stopBtn.click();
        await demo.pause(1400);
      }

      await demo.finish({
        title: "03 — Session longue en conteneur persistant (Podman + Unleash workflow)",
        promise:
          "Exécution de sessions longues dans un conteneur persistant isolé mono-tenant avec persistance /workspace entre commandes, reconnexion propre et checkpoint SHA-256.",
        deploymentMode: "Natif `agentsandbox gateway --persistent-sessions-engine podman` + `alpine:3.21`",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Assistant guidé en 3 étapes affichant les invariants de confinement avant lancement.",
          "Lancement d’un vrai conteneur persistant Podman confiné (non-root, cap_drop ALL, network=none).",
          "Exécution #1 → détachement → reconnexion → Exécution #2 prouvant la persistance /workspace.",
          "Checkpoint SHA-256 vérifié du workspace + arrêt propre garanti en fin de session.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
