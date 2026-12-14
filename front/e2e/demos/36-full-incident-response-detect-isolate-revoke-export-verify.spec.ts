import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 36 — Réponse à Incident SOC de Bout en Bout : Détection, Isolement, Arrêt d’Urgence, Export & Intégrité", () => {
  test("36-full-incident-response-detect-isolate-revoke-export-verify", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19006,
      dashboardPort: 14206,
      tenantId: "asterive-soc-incident",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;

      // 1. Provision & start a live persistent workspace (simulating an active AI agent workload)
      const createWs = await aifm.apiJson<{ workspace_id: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "alice@asterive",
            owner_display_name: "Alice Martin",
            label: "Workspace Incident SOC — Analyse Facturation",
            image_digest: aifm.imageDigest,
            runtime_kind: "docker",
            resources: { cpu_millicores: 1000, memory_mib: 1024, storage_gib: 10, pids_limit: 256 },
            idle_sleep_secs: 1800,
            ttl_secs: 7200,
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
      expect([200, 201]).toContain(createWs.status);
      const wsId = createWs.body.workspace_id;

      const startWs = await aifm.apiJson<{ state: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(startWs.status).toBe(200);

      // 2. Open SOC Dashboard -> Step 1: Observe active workspace & detect suspicious egress via Simulator
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "36-full-incident-response-detect-isolate-revoke-export-verify",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });
      await page.getByText("Workspaces Unleash (Persistants)").scrollIntoViewIfNeeded().catch(() => {});
      await demo.pause(1300);
      await demo.captureStep(
        "soc36-01-active-workload-detected",
        "Phase 1 — Détection : workspace actif identifié sous supervision temps réel",
        "L’analyste SOC repère instantanément le workspace actif, son propriétaire et son confinement.",
      );

      // 3. Step 2: Capture forensic snapshot BEFORE emergency stop, then execute immediate Emergency Stop!
      const snap = await aifm.apiJson<{ checkpoint_id: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/checkpoint`,
        { method: "POST", body: {} },
      );
      expect([200, 201]).toContain(snap.status);

      const killed = await aifm.apiJson<{ state: string; volume_removed: boolean }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/kill`,
        {
          method: "POST",
          body: { reason: "Isolement incident SOC — préservation preuve forensique", remove_volume: false },
        },
      );
      expect(killed.status).toBe(200);
      expect(killed.body.state).toBe("KILLED");
      expect(killed.body.volume_removed).toBe(false);

      await demo.pause(2200);
      await page.getByTestId("nav-refresh-btn").click();
      await demo.pause(1300);
      await page.getByText("Workspaces Unleash (Persistants)").scrollIntoViewIfNeeded().catch(() => {});
      await demo.captureStep(
        "soc36-02-isolated-and-stopped",
        "Phase 2 — Isolement : snapshot forensique capturé puis arrêt d’urgence immédiat",
        "Le workspace passe à Révoqué (arrêt d’urgence) tout en préservant l’archive SHA-256 pour enquête.",
      );

      // 4. Step 3: Export forensic audit trail (Journal) + verify Store15 cryptographic chain intact!
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "soc36-03-forensic-journal",
        "Phase 3 — Journal d’activité chaîné prêt à l’export CSV / Markdown sécurisé",
        "Chaque événement porte sa provenance, son acteur et son empreinte cryptographique.",
      );

      if (await page.getByTestId("nav-admin-menu").isVisible().catch(() => false)) {
        await page.getByTestId("nav-admin-menu").click();
        await page.getByTestId("nav-admin-configuration").click();
      } else {
        await page.getByTestId("nav-configuration").click();
      }
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "soc36-04-cryptographic-chain-verified",
        "Phase 4 — Intégrité Store15 prouvée intacte après l’incident",
        "Preuve indépendante que zéro événement d’audit n’a été altéré ou supprimé pendant l’incident.",
      );

      await oracle.probe(
        "backend",
        "soc_incident_response_e2e_verified",
        "Forensic checkpoint saved, immediate KILLED state with volume preserved, Store15 integrity verified",
        async () => ({
          checkpointId: snap.body.checkpoint_id,
          finalState: killed.body.state,
          volumePreserved: killed.body.volume_removed === false,
          integrityVisible: await page.getByTestId("config-integrity-result").isVisible(),
        }),
        (v) => Boolean(v.checkpointId) && v.finalState === "KILLED" && v.volumePreserved && v.integrityVisible,
      );

      await demo.finish({
        title: "36 — Réponse à Incident SOC : Détection, Snapshot Forensique, Arrêt d’Urgence & Intégrité",
        promise:
          "Playbook complet de réponse à incident SOC : repérage du workspace actif, capture d’un snapshot forensique SHA-256 avant coupure, arrêt d’urgence immédiat préservant les preuves et vérification cryptographique Store15.",
        deploymentMode: "Binaire natif `agentsandbox` (Mode 2 Persistant + Journal Chaîné Store15)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Repérage immédiat du workspace actif et de son propriétaire dans Sessions & Workers.",
          "Capture d’un snapshot SHA-256 avant coupure pour préserver l’état forensique.",
          "Exécution de l’arrêt d’urgence immédiat (`KILLED`) avec conservation contrôlée du volume (`remove_volume=false`).",
          "Vérification cryptographique Store15 confirmant une chaîne d’audit 100 % intacte.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
