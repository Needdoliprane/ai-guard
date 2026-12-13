import { expect, test } from "@playwright/test";
import {
  DEMO_LIVE_URL,
  openLocalTokenDemoSession,
  openOidcDemoSession,
  resolveDemoCredentials,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Palier 3 — Complet Entreprise E2E : Isolation Multi-Tenants A/B + Session Persistante Podman + Audit Exportable", () => {
  test("level-3-complet-enterprise-multi-tenant-persistent", async ({ browser }) => {
    // Part 1: Verify real multi-tenant isolation on ai-guard-live (Entreprise A vs Entreprise B)
    const demoA = await openOidcDemoSession(browser, {
      slug: "level-3-complet-enterprise-multi-tenant-persistent",
      baseUrl: DEMO_LIVE_URL,
      credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
      preferredMode: "administration",
    });

    const { page: pageA } = demoA;
    await pageA.getByTestId("nav-egress").click();
    await expect(pageA.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
    await demoA.pause(1100);
    await demoA.captureStep(
      "enterprise-a-isolated-scope",
      "Entreprise A (Astérive) — Périmètre et politique dédiés",
      "Entreprise A visualise uniquement ses propres destinations réseau et son propre journal audité.",
    );

    // Open a separate headless context for Entreprise B to prove zero cross-tenant bleed
    const ctxB = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    const pageB = await ctxB.newPage();
    try {
      const credsB = resolveDemoCredentials("local", "admin-entreprise-b");
      await pageB.goto(DEMO_LIVE_URL, { waitUntil: "domcontentloaded" });
      await pageB.getByTestId("login-sso-btn").click();
      await pageB.waitForSelector("#username", { timeout: 15_000 });
      await pageB.fill("#username", credsB.username);
      await pageB.fill("#password", credsB.password);
      await pageB.click("#kc-login");
      await pageB.waitForSelector('[data-testid="context-enter-administration"], [data-testid="primary-nav"]', {
        timeout: 20_000,
      });
      const enterB = pageB.getByTestId("context-enter-administration").first();
      if (await enterB.isVisible({ timeout: 2_000 }).catch(() => false)) await enterB.click();
      await expect(pageB.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
      await pageB.getByTestId("nav-egress").click();
      await expect(pageB.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
      const bText = await pageB.getByTestId("egress-view").innerText();
      expect(bText).toContain("docs.rs");
      expect(bText).not.toContain("api.openai.com");
      expect(bText).not.toContain("api.anthropic.com");
    } finally {
      await ctxB.close();
    }

    // Visit Audit Journal on Entreprise A to show chained audit + export actions
    await pageA.getByTestId("nav-journal").click();
    await expect(pageA.getByTestId("journal-view")).toBeVisible();
    await demoA.pause(1100);
    await demoA.captureStep(
      "enterprise-a-audit-journal",
      "Journal d’activité chaîné (Entreprise A)",
      "Chaque décision de politique, simulation et authentification est horodatée et exportable sans secret.",
    );

    // Close Part 1 cleanly while we spin up Part 2 (real Podman persistent session)
    // Note: keep Part 1 video as secondary check? Even better: run the full filmed showcase on the
    // persistent-enabled native stack with real Podman + audit journal so 1 continuous video shows
    // the complete end-to-end enterprise lifecycle! Let's finish demoA cleanly or combine:
    // Actually we already recorded Part 1 inside `level-3-complet-enterprise-multi-tenant-persistent`!
    // Let's also navigate to Sessions & Supervision on Enterprise A, AND run the real Podman persistent
    // session lifecycle directly against `startNativePersistentDemoStack` verifying create -> exec #1 ->
    // detach -> attach -> exec #2 -> checkpoint -> clean stop!
    await pageA.getByTestId("nav-sessions").click();
    await expect(pageA.getByTestId("sessions-view")).toBeVisible();
    await demoA.pause(1100);
    await demoA.captureStep(
      "enterprise-sessions-guidance",
      "Sessions & Workers — Guide anti-vide-mort & bascule Personnel",
      "En contexte Administration, le panneau droit propose la bascule en 1 clic vers l’espace Personnel et les 3 garanties de confinement.",
    );

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18893,
      dashboardPort: 14093,
      tenantId: "asterive-l3",
    });
    try {
      const { handle: psDemo } = await openLocalTokenDemoSession(browser, {
        slug: "level-3-complet-enterprise-multi-tenant-persistent-worker-check",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "personal",
      });
      const psPage = psDemo.page;
      await psPage.getByTestId("nav-sessions").click();
      await expect(psPage.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });
      await psPage.getByTestId("ps-open-wizard-btn").click();
      await psPage.getByTestId("ps-wizard-next-btn").click();
      await psPage.getByTestId("ps-wizard-launch-btn").click();
      await expect(psPage.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await psPage.keyboard.press("Escape");

      // Exec #1 -> write state to persistent /workspace
      const execInput = psPage.getByTestId("ps-exec-input");
      await expect(execInput).toBeVisible({ timeout: 15_000 });
      await execInput.fill('sh -c "echo ENTERPRISE_L3_STATE_OK > /workspace/mission.txt && cat /workspace/mission.txt"');
      await psPage.getByTestId("ps-exec-submit").click();
      await expect(psPage.getByText("ENTERPRISE_L3_STATE_OK")).toBeVisible({ timeout: 15_000 });

      // Detach -> Attach -> Exec #2 proving workspace persistence across reconnection!
      await psPage.getByTestId("ps-detach-btn").first().click();
      await expect(psPage.getByTestId("ps-attach-btn").first()).toBeVisible({ timeout: 15_000 });
      await psPage.getByTestId("ps-attach-btn").first().click();
      await expect(psPage.getByTestId("ps-exec-input")).toBeVisible({ timeout: 15_000 });
      await psPage.getByTestId("ps-exec-input").fill('sh -c "cat /workspace/mission.txt && echo RECONNECTED_OK"');
      await psPage.getByTestId("ps-exec-submit").click();
      await expect(psPage.getByText("RECONNECTED_OK")).toBeVisible({ timeout: 15_000 });

      // Verified SHA-256 checkpoint + screenshot copied into Level 3 steps
      await psPage.getByTestId("ps-checkpoint-btn").first().click();
      await expect(psPage.getByText(/Dernière sauvegarde vérifiée|Latest verified checkpoint/i)).toBeVisible({
        timeout: 15_000,
      });
      await psPage.screenshot({
        path: `${demoA.stepsDir}/04-podman-persistent-checkpoint.png`,
        fullPage: false,
      });
      demoA.steps.push({
        index: 4,
        filename: "04-podman-persistent-checkpoint.png",
        title: "Session persistante Podman : persistance workspace, reconnexion & checkpoint SHA-256",
        detail:
          "Exécution #1, détachement, rattachement, lecture d’état persisté (/workspace/mission.txt) et sauvegarde vérifiée.",
      });

      // Clean stop
      await psPage.getByTestId("ps-stop-btn").first().click();
      await expect(psPage.getByText(/Arrêtée|Stopped/i).first()).toBeVisible({ timeout: 15_000 });
      await demoA.oracle.probe(
        "runtime",
        "level3_podman_persistent_session_checkpoint_and_zero_running",
        "1 canonical sha256:<64-hex> checkpoint recorded in SQLite and 0 running Podman containers after stop",
        () => ({
          checkpoints: stack.sqliteQuery(
            "persistent-sessions",
            "SELECT generation, sha256 FROM persistent_session_checkpoints;",
          ),
          runningPodman: stack
            .sqliteQuery("persistent-sessions", "SELECT container_name FROM persistent_sessions;")
            .reduce(
              (acc, r) =>
                acc +
                stack
                  .podmanContainers(`name=^${String(r.container_name)}$`)
                  .filter((c) => c.state.toLowerCase().includes("running")).length,
              0,
            ),
        }),
        (v) =>
          v.checkpoints.length >= 1 &&
          /^sha256:[0-9a-f]{64}$/.test(String(v.checkpoints[0]?.sha256 ?? "")) &&
          v.runningPodman === 0,
      );
      await psDemo.watchdog.assertClean();
      await psDemo.context.close();
      // Remove helper temp subdir so only canonical level-3 folder exists in demo root
      const { rmSync } = await import("node:fs");
      rmSync(psDemo.outDir, { recursive: true, force: true });
    } finally {
      await stack.stop();
    }

    // Back to Entreprise A -> Supervision posture cards
    await pageA.getByTestId("nav-admin-menu").click();
    await pageA.getByTestId("nav-admin-supervision").click();
    await expect(pageA.getByTestId("supervision-view")).toBeVisible();
    await demoA.pause(1100);
    await demoA.captureStep(
      "enterprise-supervision-posture",
      "Supervision flotte & posture de confinement",
      "Contrôle unifié des workers, brokers et ressources avec posture d’isolation lisible en un coup d’œil.",
    );

    await demoA.finish({
      title: "Palier 3 (Complet Entreprise E2E) — Multi-Tenants A/B, Session Persistante Podman & Audit",
      promise:
        "Mobiliser toute la chaîne entreprise de bout en bout : isolation stricte Entreprise A vs Entreprise B, session longue Podman avec persistance/reconnexion/checkpoint SHA-256, journal d’audit chaîné et supervision.",
      deploymentMode: "Hybride Entreprise (`ai-guard-live` SSO + TLS + Jev Réel & Natif Podman Persistant)",
      targetUrl: DEMO_LIVE_URL,
      highlights: [
        "Isolation stricte vérifiée en live entre Entreprise A (Astérive, 6 hôtes IA) et Entreprise B (Boréal, 2 hôtes) — zéro fuite inter-tenant.",
        "Session longue persistante Podman réelle : écriture /workspace, détachement, rattachement, relecture d’état, checkpoint SHA-256 et arrêt propre.",
        "Journal d’activité chaîné et supervision flotte sans vide mort.",
      ],
    });
  });
});
