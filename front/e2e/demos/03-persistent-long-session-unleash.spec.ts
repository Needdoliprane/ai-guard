import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 03 — Session longue persistante & Workspace Unleash via proxy UI", () => {
  test.setTimeout(240_000);

  test("03-persistent-long-session-unleash", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18883,
      dashboardPort: 14083,
      tenantId: "00000001-0000-4000-8000-000000000003",
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;

      // Provision a real Mode 2 Persistent Unleash Workspace so the UI Proxy (/ui-proxy/workspaces/<id>)
      // and structured workspace inspection drawer are live right inside Sessions & Workers!
      const createWs = await aifm.apiJson<{ workspace_id: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "alice@asterive",
            owner_display_name: "Alice Martin",
            label: "Workspace Unleash — Session longue",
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
      const startWs = await aifm.apiJson<{ state: string; ui_base_path: string; workload_name: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(startWs.status).toBe(200);
      expect(startWs.body.state).toBe("RUNNING");
      expect(startWs.body.ui_base_path).toBe(`/ui-proxy/workspaces/${wsId}`);
      const wsWorkload = startWs.body.workload_name;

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
      await demo.pause(1000);

      // Step 1: Open Persistent Session Wizard
      await page.getByTestId("ps-open-wizard-btn").click();
      await expect(page.getByTestId("ps-wizard-step-1")).toBeVisible();
      await demo.pause(1100);

      // Step 2: Confinement preview (non-root, cap_drop: ALL, network=none, Zero-Secret) -> Launch!
      await page.getByTestId("ps-wizard-next-btn").click();
      await expect(page.getByTestId("ps-wizard-step-2")).toBeVisible();
      await demo.pause(1300);
      await demo.captureStep(
        "ps-wizard-confinement",
        "Assistant de session persistante — Profil de confinement",
        "Prévisualisation des garde-fous non négociables : 1 conteneur = 1 tenant, non-root, cap_drop ALL, zéro secret et volume /workspace dédié.",
      );

      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await demo.pause(1100);
      await page.keyboard.press("Escape");

      await expect(page.getByTestId("persistent-session-card").first()).toBeVisible({ timeout: 20_000 });
      await demo.pause(1000);

      await demo.oracle.probe(
        "runtime",
        "podman_persistent_session_running",
        "1 real Podman persistent-session container running matching persistent_sessions.container_name",
        () =>
          stack
            .sqliteQuery("persistent-sessions", "SELECT state, container_name FROM persistent_sessions;")
            .map((r) => ({
              state: r.state,
              runtime: stack.podmanContainers(`name=^${String(r.container_name)}$`).map((c) => c.state),
            })),
        (rows) => rows.length >= 1 && rows.some((r) => r.state === "running" && r.runtime.includes("running")),
      );

      // Command #1: create durable state file in /workspace inside the real Podman container
      const execInput = page.getByTestId("ps-exec-input").first();
      await expect(execInput).toBeVisible();
      await execInput.fill("/bin/touch /workspace/unleash-step1-persisted.txt");
      await page.getByTestId("ps-exec-submit").first().click();
      await demo.pause(1400);
      await demo.captureStep(
        "ps-active-exec1",
        "Exécution #1 dans le conteneur persistant",
        "Création d’un artefact durable /workspace/unleash-step1-persisted.txt dans le conteneur confiné Podman.",
      );

      // Detach -> Re-attach operator session
      const detachBtn = page.getByTestId("ps-detach-btn").first();
      if (await detachBtn.isVisible().catch(() => false)) {
        await detachBtn.click();
        await demo.pause(1000);
        const attachBtn = page.getByTestId("ps-attach-btn").first();
        await expect(attachBtn).toBeVisible({ timeout: 15_000 });
        await attachBtn.click();
        await demo.pause(1000);
      }

      // Command #2: list /workspace proving state persisted across commands & detach/attach!
      await execInput.fill("/bin/ls -la /workspace");
      await page.getByTestId("ps-exec-submit").first().click();
      await expect(page.getByText("unleash-step1-persisted.txt")).toBeVisible({ timeout: 20_000 });
      await demo.pause(1300);
      await demo.captureStep(
        "ps-reattached-exec2",
        "Reconnexion & persistance d’état vérifiée (Exécution #2)",
        "Après détachement et reconnexion, `/bin/ls -la /workspace` confirme la présence durable de `unleash-step1-persisted.txt`.",
      );

      // Workspace SHA-256 Checkpoint
      await page.getByTestId("ps-checkpoint-btn").first().click();
      await expect(page.getByText(/Dernière sauvegarde vérifiée|Latest verified checkpoint/i)).toBeVisible({
        timeout: 15_000,
      });
      await demo.pause(1200);
      await demo.captureStep(
        "ps-checkpoint-verified",
        "Snapshot / Checkpoint SHA-256 du workspace",
        "Création d’une archive vérifiée par empreinte SHA-256 du volume /workspace isolé.",
      );

      await demo.oracle.probe(
        "backend",
        "sqlite_persistent_session_checkpoint_sha256",
        "persistent_session_checkpoints contains a verified canonical sha256:<64-hex> entry",
        () =>
          stack.sqliteQuery(
            "persistent-sessions",
            "SELECT generation, sha256 FROM persistent_session_checkpoints ORDER BY created_at_ms DESC LIMIT 1;",
          ),
        (rows) => rows.length === 1 && rows[0]?.generation === 1 && /^sha256:[0-9a-f]{64}$/.test(String(rows[0]?.sha256 ?? "")),
      );

      // Clean stop of the persistent session
      await page.getByTestId("ps-stop-btn").first().click();
      await demo.pause(900);

      // Switch to administration context to showcase the live Persistent Unleash Workspace
      // with its /ui-proxy/workspaces/<id> link & structured inspection drawer!
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("switch-context-administration").click();
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId(`pw-row-${wsId}`)).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId(`pw-open-ui-${wsId}`)).toHaveAttribute(
        "href",
        new RegExp(`^https?://localhost:\\d+/ui-proxy/workspaces/${wsId}$`),
      );
      await page.getByTestId(`pw-inspect-${wsId}`).click();
      await expect(page.getByTestId("pw-inspection-drawer")).toBeVisible();
      await demo.pause(1300);
      await demo.captureStep(
        "unleash-workspace-ui-proxy",
        "Workspace Unleash persistant & lien proxy UI (/ui-proxy/workspaces/<id>)",
        "Supervision directe du workspace Unleash actif avec accès proxy UI sécurisé et tiroir d’inspection sans JSON brut.",
      );
      await page.keyboard.press("Escape");

      // Cleanly tear down workspace from Dashboard — verify ui-ticket works before kill and is refused after kill!
      await demo.oracle.probe(
        "partner",
        "unleash_ui_ticket_issued_while_running",
        "POST /ui-ticket returns 200/201 with scoped ticket before kill",
        async () => {
          const ticketRes = await aifm.apiJson<{ ticket?: string; ticket_id?: string; ui_base_path?: string }>(
            `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/ui-ticket`,
            {
              method: "POST",
              body: {
                schema_version: "aifm.persistent-workspace.v1",
                owner_principal_id: "alice@asterive",
              },
            },
          );
          return { status: ticketRes.status, hasTicket: Boolean(ticketRes.body.ticket || ticketRes.body.ticket_id) };
        },
        (v) => (v.status === 200 || v.status === 201) && v.hasTicket,
      );

      await page.getByTestId(`pw-kill-${wsId}`).click();
      await page.getByTestId("pw-kill-remove-volume").check();
      await page.getByTestId("pw-kill-dialog-confirm").click();
      await expect(page.getByTestId("pw-kill-dialog")).toBeHidden();

      await demo.oracle.probe(
        "runtime",
        "unleash_workspace_zero_residual_after_kill",
        "0 residual Podman containers for destroyed workspace and ui-ticket refused (403) post-kill",
        async () => {
          const containers = stack.podmanContainers(`name=^${wsWorkload}$`).length;
          const postKillTicket = await aifm.apiJson<Record<string, unknown>>(
            `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/ui-ticket`,
            {
              method: "POST",
              body: {
                schema_version: "aifm.persistent-workspace.v1",
                owner_principal_id: "alice@asterive",
              },
            },
          );
          return { containers, postKillTicketStatus: postKillTicket.status };
        },
        (v) => v.containers === 0 && v.postKillTicketStatus === 403,
      );

      await demo.finish({
        title: "03 — Session longue persistante & Workspace Unleash via proxy UI",
        promise:
          "Exécution de sessions longues en conteneur persistant isolé mono-tenant (persistance /workspace, reconnexion, checkpoint SHA-256) et pilotage du workspace Unleash via son proxy UI `/ui-proxy/workspaces/<id>`.",
        deploymentMode: "Natif `agentsandbox gateway --persistent-sessions-engine podman --aifm-config`",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Assistant guidé en 3 étapes affichant les invariants de confinement avant lancement.",
          "Exécution #1 → détachement → reconnexion → Exécution #2 prouvant la persistance `/workspace`.",
          "Checkpoint SHA-256 vérifié du workspace + arrêt propre garanti en fin de session.",
          "Workspace Unleash persistant actif avec lien `/ui-proxy/workspaces/<id>`, tiroir d’inspection structuré et arrêt d’urgence propre.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
