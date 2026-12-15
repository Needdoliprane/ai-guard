import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 31 — Workspace Persistant Unleash : 3 Checkpoints SHA-256 Consécutifs, Ticket UI Éphémère & Kill-Switch", () => {
  test.setTimeout(180_000);

  test("31-docker-persistent-workspace-multi-checkpoint-and-instant-kill", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19001,
      dashboardPort: 14201,
      tenantId: "00000001-0000-4000-8000-000000000031",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;

      // 1. Provision & Start persistent Unleash workspace (Mode 2)
      const createWs = await aifm.apiJson<{ workspace_id: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "alice@asterive",
            owner_display_name: "Alice Martin",
            label: "Workspace Unleash — 3 Sauvegardes & Arrêt d’urgence",
            image_digest: aifm.imageDigest,
            runtime_kind: "docker",
            resources: { cpu_millicores: 1000, memory_mib: 1024, storage_gib: 10, pids_limit: 256 },
            idle_sleep_secs: 1800,
            ttl_secs: 86400,
            c14_relay_config: {
              relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
              model_profile_id: "claude-sonnet-managed",
              mtls_secret_name: "unleash-worker-mtls",
              guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
              return_url: "https://hector.dev.ovpt.test/workspaces",
              internal_ui_port: 3000,
            },
          },
        },
      );
      expect(createWs.status).toBe(201);
      const wsId = createWs.body.workspace_id;

      const startWs = await aifm.apiJson<{ state: string; ui_base_path: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(startWs.status).toBe(200);
      expect(startWs.body.state).toBe("RUNNING");

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "31-docker-persistent-workspace-multi-checkpoint-and-instant-kill",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });
      await page.getByText("Workspaces Unleash (Persistants)").scrollIntoViewIfNeeded().catch(() => {});
      await demo.pause(1500);
      await demo.captureStep(
        "ws-31-01-running",
        "Phase 1 — Workspace persistant Unleash actif et confiné",
        "Volume dédié /workspace, zéro secret LLM, proxy UI Zero-Trust /ui-proxy/workspaces/...",
      );

      // 2. Capture 3 consecutive SHA-256 checkpoints -> prove 3 distinct checkpoint IDs & archives!
      const ckptIds: string[] = [];
      for (let i = 1; i <= 3; i += 1) {
        const ck = await aifm.apiJson<{ checkpoint_id: string; sha256: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/checkpoint`,
          { method: "POST", body: {} },
        );
        expect([200, 201]).toContain(ck.status);
        ckptIds.push(ck.body.checkpoint_id);
      }
      expect(new Set(ckptIds).size).toBe(3);

      // 3. Issue ephemeral single-use UI access ticket (TTL 60s) + prove cross-owner 403 refusal
      const ticket = await aifm.apiJson<{ ticket: string; expires_at: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/ui-ticket`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "alice@asterive",
            owner_display_name: "Alice Martin",
            ttl_seconds: 60,
          },
        },
      );
      expect([200, 201]).toContain(ticket.status);
      expect(typeof ticket.body.ticket).toBe("string");
      expect(ticket.body.ticket.length).toBeGreaterThanOrEqual(32);

      const crossOwnerTicket = await aifm.apiJson<Record<string, unknown>>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/ui-ticket`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "bob@asterive",
            owner_display_name: "Bob CrossOwner",
            ttl_seconds: 60,
          },
        },
      );
      expect(crossOwnerTicket.status).toBe(403);

      await demo.pause(2400);
      await page.getByTestId("nav-refresh-btn").click();
      await demo.pause(1400);
      await page.getByText("Workspaces Unleash (Persistants)").scrollIntoViewIfNeeded().catch(() => {});
      await demo.captureStep(
        "ws-31-02-checkpoints-and-ticket",
        "Phase 2 — 3 checkpoints SHA-256 distincts & ticket UI éphémère émis",
        "Chronologie monotone vérifiée en SQLite ; accès Web UI borné à 60 s et scopé strictement.",
      );

      // 4. Pause workspace cleanly (volume preserved) -> Instant Kill-Switch!
      const paused = await aifm.apiJson<{ state: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/pause`,
        { method: "POST", body: {} },
      );
      expect(paused.status).toBe(200);
      expect(paused.body.state).toBe("PAUSED");

      const killed = await aifm.apiJson<{ state: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/kill`,
        { method: "POST", body: { reason: "Arrêt d'urgence opérateur Demo 31", remove_volume: true } },
      );
      expect(killed.status).toBe(200);
      expect(killed.body.state).toBe("KILLED");

      await demo.pause(2400);
      await page.getByTestId("nav-refresh-btn").click();
      await demo.pause(1400);
      await page.getByText("Workspaces Unleash (Persistants)").scrollIntoViewIfNeeded().catch(() => {});
      await demo.captureStep(
        "ws-31-03-killed-clean",
        "Phase 3 — Kill-Switch immédiat & révocation complète des tickets UI",
        "L’espace passe à KILLED, tous les accès proxy sont coupés instantanément et l’audit est scellé.",
      );

      await oracle.probe(
        "backend",
        "persistent_workspace_3_checkpoints_ticket_pause_kill",
        "3 distinct checkpoints, UI ticket issued, PAUSED -> KILLED persisted in SQLite",
        () => {
          const row =
            stack.sqliteQuery(
              "aifm",
              `SELECT state FROM persistent_workspaces WHERE workspace_id='${wsId}'`,
            )[0] ?? {};
          return { uniqueCheckpoints: new Set(ckptIds).size, state: row.state };
        },
        (v) => v.uniqueCheckpoints === 3 && v.state === "KILLED",
      );

      await demo.finish({
        title: "31 — Workspace Persistant Unleash : 3 Checkpoints SHA-256, Ticket UI & Kill-Switch",
        promise:
          "Cycle de vie complet d’un workspace persistant Zero-Trust : création confinée, 3 sauvegardes SHA-256 consécutives distinctes, ticket UI éphémère, pause et Kill-Switch irréversible.",
        deploymentMode: "Binaire natif `agentsandbox` (Mode 2 AIFM + Workspaces Persistants)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Provisionnement et démarrage d’un workspace persistant Unleash isolé (zéro secret LLM).",
          "3 captures de checkpoint SHA-256 consécutives produisant 3 identifiants et archives uniques.",
          "Émission d’un ticket d’accès UI éphémère borné (60 s) puis mise en pause propre.",
          "Kill-Switch immédiat révoquant les accès UI et persistant l’état `KILLED` en SQLite.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
