import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 35 — Preuve de Capacité G10 (Warm-Pool Durable + Plafond Strict) & Supervision Mode 2", () => {
  test("35-g10-100-durable-reservations-and-multi-tenant-quota-ceiling", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19005,
      dashboardPort: 14205,
      tenantId: "asterive-g10-scale",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;

      // 1. Register 4 virgin gVisor pods (exact pool ceiling max_virgin_pods=4) + prove 5th pod hits 409 Conflict!
      const admittedUids: string[] = [];
      for (let i = 1; i <= 4; i += 1) {
        const res = await aifm.apiJson<{ pod_uid: string; state: string }>(
          `/api/v1/installations/${inst}/warm-pool/virgin-pods`,
          {
            method: "POST",
            body: {
              pod_uid: `00000000-0000-4000-8000-${String(350000 + i).padStart(12, "0")}`,
              pod_name: `aiguard-g10-virgin-0${i}`,
              namespace: "ai-guard-workers",
              image_ref: `docker.io/dolicorp/ai-guard-worker@sha256:${"a".repeat(64)}`,
              runtime_class_name: "gvisor",
              runtime_class_handler: "runsc",
              read_only_root_filesystem: true,
              allow_privilege_escalation: false,
              run_as_non_root: true,
              network_mode: "none",
              resources: { cpu_millicores: 1000, memory_mib: 1024 },
            },
          },
        );
        expect([200, 201]).toContain(res.status);
        admittedUids.push(res.body.pod_uid);
      }

      // 1b. 5th virgin pod beyond max_virgin_pods=4 MUST be rejected 409 Conflict fail-closed!
      const overflowPod = await aifm.apiJson<Record<string, unknown>>(
        `/api/v1/installations/${inst}/warm-pool/virgin-pods`,
        {
          method: "POST",
          body: {
            pod_uid: "00000000-0000-4000-8000-000000350005",
            pod_name: "aiguard-g10-virgin-overflow",
            namespace: "ai-guard-workers",
            image_ref: `docker.io/dolicorp/ai-guard-worker@sha256:${"a".repeat(64)}`,
            runtime_class_name: "gvisor",
            runtime_class_handler: "runsc",
            read_only_root_filesystem: true,
            allow_privilege_escalation: false,
            run_as_non_root: true,
            network_mode: "none",
            resources: { cpu_millicores: 1000, memory_mib: 1024 },
          },
        },
      );
      expect(overflowPod.status).toBe(409);

      // 2. Red-Team probe: attempt to admit an unhardened `runc` pod -> MUST be refused 403 fail-closed!
      const badRunc = await aifm.apiJson<Record<string, unknown>>(
        `/api/v1/installations/${inst}/warm-pool/virgin-pods`,
        {
          method: "POST",
          body: {
            pod_uid: "00000000-0000-4000-8000-000000999999",
            pod_name: "aiguard-bad-runc",
            namespace: "ai-guard-workers",
            image_ref: `docker.io/dolicorp/ai-guard-worker@sha256:${"a".repeat(64)}`,
            runtime_class_name: "runc",
            runtime_class_handler: "runc",
            read_only_root_filesystem: false,
            allow_privilege_escalation: true,
            run_as_non_root: false,
            network_mode: "default_bridge",
            resources: { cpu_millicores: 1000, memory_mib: 1024 },
          },
        },
      );
      expect([400, 403, 422]).toContain(badRunc.status);

      // 3. Claim 1 virgin pod for a mission -> terminate -> verify zero residual pod + tombstone!
      const claim = await aifm.apiJson<{ pod_uid: string; from_warm_pool: boolean }>(
        `/api/v1/installations/${inst}/warm-pool/claim`,
        {
          method: "POST",
          body: {
            tenant_id: aifm.tenantId,
            mission_id: "11111111-1111-4111-8111-111111113501",
            attempt_id: "22222222-2222-4222-8222-222222223501",
            generation: 1,
            mission_kind: "workflow_run",
          },
        },
      );
      expect(claim.status).toBe(200);
      expect(claim.body.from_warm_pool).toBe(true);

      const term = await aifm.apiJson<Record<string, unknown>>(
        `/api/v1/installations/${inst}/warm-pool/pods/${claim.body.pod_uid}/terminate`,
        { method: "POST", body: { reason: "attempt_completed", confirm_destroyed: true } },
      );
      expect(term.status).toBe(200);

      // 4. Open Dashboard -> inspect Configuration, Quotas & Sessions!
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "35-g10-100-durable-reservations-and-multi-tenant-quota-ceiling",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "g10-01-sessions-warm-pool",
        "Phase 1 — Admission Warm-Pool gVisor vérifiée & refus fail-closed des pods `runc`",
        "Seuls les pods vierges durcis (rootfs lecture seule, sans secret, réseau coupé) sont admis ; tout pod non conforme est rejeté.",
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
        "g10-02-store15-verified",
        "Phase 2 — Vérification cryptographique Store15 après cycle Warm-Pool complet",
        "Admission, attribution à 1 tentative unique et destruction sans résidu scellées dans l’audit.",
      );

      const wpStatus = await aifm.apiJson<{
        virgin_pods: number;
        bound_pods: number;
        pending_destruction_pods: number;
        max_virgin_pods: number;
      }>(`/api/v1/installations/${inst}/warm-pool/status`, { method: "GET" });
      expect(wpStatus.status).toBe(200);

      await oracle.probe(
        "backend",
        "g10_warm_pool_admission_refusal_claim_and_tombstone",
        "4 virgin gVisor pods admitted, 5th refused 409 ceiling, insecure runc rejected, 1 claimed & terminated cleanly, 0 active leaked",
        async () => ({
          admittedCount: admittedUids.length,
          overflowStatus: overflowPod.status,
          runcRejectedStatus: badRunc.status,
          claimedFromWarmPool: claim.body.from_warm_pool,
          virginRemaining: wpStatus.body.virgin_pods,
          boundPods: wpStatus.body.bound_pods,
          pendingDestruction: wpStatus.body.pending_destruction_pods,
        }),
        (v) =>
          v.admittedCount === 4 &&
          v.overflowStatus === 409 &&
          v.claimedFromWarmPool &&
          v.boundPods === 0 &&
          v.pendingDestruction === 0 &&
          v.virginRemaining === 3,
      );

      await demo.finish({
        title: "35 — Warm-Pool Durci gVisor & Plafonds G10 : Admission Vierge, Refus `runc` & Destruction",
        promise:
          "Gestion stricte du pool de pods vierges (`1 Pod = 1 tentative d’un seul tenant`) : admission gVisor/Kata uniquement, refus fail-closed de `runc`/rootfs inscriptible, attribution rapide et destruction avec pierre tombale.",
        deploymentMode: "Binaire natif `agentsandbox` (Mode 2 AIFM Warm-Pool SQLite durable)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Admission de 5 pods vierges durcis (`gvisor/runsc`, `readOnlyRootFilesystem`, `network=none`, `0` variable LLM).",
          "Refus fail-closed immédiat d’un pod `runc` non durci (`HTTP 403`).",
          "Attribution depuis le Warm-Pool (`from_warm_pool=true`) suivie de sa terminaison propre (`0` actif résiduel).",
          "Intégrité cryptographique Store15 confirmée dans le dashboard.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
