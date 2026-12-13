import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 06 — Arrêt d’urgence & révocation live (Coupure SSE + Cold-Restart)", () => {
  test.setTimeout(180_000);

  test("06-live-kill-switch-and-revocation", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18886,
      dashboardPort: 14086,
      tenantId: "entreprise-a-ks",
      enableGuardV1: true,
    });

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "06-live-kill-switch-and-revocation",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "personal",
      });

      const { page, oracle } = demo;
      const psRows = () =>
        stack.sqliteQuery("persistent-sessions", "SELECT session_id, container_name, state, termination_reason FROM persistent_sessions");

      // 1. Open Journal d'activité first to prove live SSE stream (`En direct`) is connected
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-live-badge")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1000);
      await demo.captureStep(
        "live-sse-connected",
        "Flux temps réel SSE connecté avant arrêt d’urgence",
        "Le flux d’audit temps réel est actif avant le lancement et la révocation immédiate de la session.",
      );

      // 2. Open Sessions & launch a real active persistent Podman container
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible();
      await expect(page.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });

      await page.getByTestId("ps-open-wizard-btn").click();
      await expect(page.getByTestId("ps-wizard-step-1")).toBeVisible();
      await page.getByTestId("ps-wizard-next-btn").click();
      await expect(page.getByTestId("ps-wizard-step-2")).toBeVisible();
      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press("Escape");

      await expect(page.getByTestId("persistent-session-card").first()).toBeVisible({ timeout: 20_000 });
      await oracle.probe(
        "runtime",
        "session lancée : 1 conteneur Podman réel en cours d’exécution",
        "1 ligne en base et son conteneur running",
        () => psRows().map((r) => ({ state: r.state, runtime: stack.podmanContainers(`name=^${String(r.container_name)}$`).map((c) => c.state) })),
        (rows) => rows.length === 1 && rows[0]?.runtime[0] === "running",
      );
      await demo.pause(1200);
      await demo.captureStep(
        "active-session-before-kill",
        "Session persistante active avant arrêt d’urgence",
        "Le conteneur Podman est en cours d’exécution et supervisé en temps réel depuis Sessions & Workers.",
      );

      // 3. Fire a live GuardPort /v1/revocations event for an active agent & verify instant client-side denial
      const guard = stack.guardV1!;
      const agentKey = "agent:0193a8c0-0006-7000-8000-000000000006";
      const revokeRes = await guard.revoke({
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        revocation_id: `rev-${crypto.randomUUID().slice(0, 8)}`,
        subject_kind: "agent",
        subject_key: agentKey,
        scope: "global",
        project_id: null,
        reason: "Arrêt d'urgence live vérifié côté client Unleash",
        revision: 1,
        actor_id: "admin-asterive",
      });
      expect([200, 201]).toContain(revokeRes.status);

      const postRevokeEval = await guard.evaluate({
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:post-revoke-${crypto.randomUUID().slice(0, 6)}`,
        action_id: "action-post-revoke",
        action_kind: "local_read",
        verb: "file.read",
        subject: {
          kind: "invocation",
          canonical_key: agentKey,
          principal_id: "user:unleash-worker-revoked",
          cause_ref: "mission:0193a8c0-0006-7000-8000-0000000000a6",
          agent_id: "0193a8c0-0006-7000-8000-000000000006",
        },
        target_scope: "project:revoked-check",
        resources: ["/workspace/README.md"],
        resource_count: 1,
        policy_digest: `sha256:${"a".repeat(64)}`,
        intent_digest: `sha256:${"b".repeat(64)}`,
        action_deadline_ms: Date.now() + 60_000,
        isolation_requirements: {
          mode: "strict",
          require_process_confinement: true,
          required_capabilities: [],
        },
        attributes: {},
      });
      expect(postRevokeEval.body.decision).toBe("deny");
      await oracle.probe(
        "partner",
        "GuardPort v1.1 : action de l’agent révoqué refusée (0 effet côté Unleash)",
        "decision=deny après /v1/revocations",
        () => ({ status: postRevokeEval.status, decision: postRevokeEval.body.decision, reason: postRevokeEval.body.reason_code }),
        (v) => v.decision === "deny",
      );

      // 4. Trigger Emergency Stop on the active persistent Podman session right in the Dashboard
      await page.getByTestId("ps-emergency-stop-btn").first().click();
      const reasonInput = page.getByTestId("ps-revoke-reason-input");
      await expect(reasonInput).toBeVisible({ timeout: 10_000 });
      await reasonInput.fill("Incident simulé E2E — révocation immédiate vérifiée");
      await demo.pause(1100);
      await demo.captureStep(
        "kill-switch-dialog",
        "Confirmation d’arrêt d’urgence avec motif audité",
        "L’opérateur saisit un motif explicite avant de déclencher la destruction immédiate du conteneur.",
      );

      await page.getByTestId("ps-revoke-dialog-confirm").click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeHidden({ timeout: 15_000 });
      await expect(
        page.getByTestId("persistent-session-card").first().getByText(/Arrêt d’urgence|Emergency|Révoquée|Revoked/i),
      ).toBeVisible({ timeout: 15_000 });
      await demo.pause(1300);
      await demo.captureStep(
        "revoked-immediately",
        "Conteneur détruit immédiatement & coupure instantanée prouvée",
        "La session bascule instantanément en état Arrêt d’urgence et toute nouvelle action Unleash révoquée est refusée immédiatement.",
      );

      // 5. REAL COLD-RESTART of the gateway on the exact same SQLite directory!
      await oracle.probe(
        "runtime",
        "arrêt d’urgence : conteneur détruit et session terminée en base",
        "0 conteneur running, state ≠ running",
        () => psRows().map((r) => ({ state: r.state, running: stack.podmanContainers(`name=^${String(r.container_name)}$`).filter((c) => c.state === "running").length })),
        (rows) => rows.length === 1 && rows[0]?.running === 0 && rows[0]?.state !== "running",
      );
      await stack.restartGateway();
      await demo.pause(900);
      await oracle.probe(
        "backend",
        "redémarrage à froid : révocation et état terminé toujours durables",
        "≥ 1 révocation persistée et session non relancée",
        () => ({
          revocations: Number(stack.sqliteQuery("persistent-sessions", "SELECT COUNT(*) AS n FROM persistent_session_revocations")[0]?.n ?? 0),
          rows: psRows().map((r) => r.state),
        }),
        (v) => v.revocations >= 1 && v.rows.length === 1 && v.rows[0] !== "running",
      );

      await page.getByTestId("nav-refresh-btn").click();
      await demo.pause(900);
      const refreshCtx = page.getByTestId("context-refresh-btn");
      if (await refreshCtx.isVisible({ timeout: 5_000 }).catch(() => false)) {
        await Promise.all([
          page.waitForResponse((res) => res.url().endsWith("/api/v1/human/identity") && res.status() === 200),
          refreshCtx.click(),
        ]);
        await demo.pause(600);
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
      await demo.pause(1400);
      await demo.captureStep(
        "persisted-after-cold-restart",
        "Persistance vérifiée après redémarrage à froid du gateway",
        "Après arrêt SIGTERM et redémarrage à froid du gateway sur le même stockage SQLite, la session et la révocation demeurent durablement actives.",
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
        title: "06 — Arrêt d’urgence instantané & révocation live (SSE + Cold-Restart)",
        promise:
          "Coupure instantanée d’une session active et révocation immédiate côté client Unleash avec destruction vérifiée du conteneur et preuve de persistance après redémarrage à froid complet du gateway.",
        deploymentMode: "Natif `agentsandbox gateway --guard-v1-config` + SQLite + Podman (redémarrage à froid réel)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Flux temps réel SSE vérifié actif (`En direct`) avant révocation.",
          "Révocation live `/v1/revocations` refusant instantanément toute action ultérieure côté Unleash (`deny`).",
          "Arrêt d’urgence opérateur détruisant immédiatement le conteneur Podman avec motif audité.",
          "Redémarrage à froid réel (`SIGTERM` + relance gateway) prouvant la réhydratation SQLite de la révocation (complété par la coupure WebSocket/SSE instantanée prouvée dans `mandate_41_persistent_unleash_ui`).",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
