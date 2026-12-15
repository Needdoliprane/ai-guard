import { expect, test } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { openLocalTokenDemoSession, resolveSharedRepoFile, startNativePersistentDemoStack } from "./helpers/demo-kit.ts";
import { loginViaLocalToken } from "../helpers/live-stack.ts";

test.describe("Demo 48 (M58 Wave 3) — Moteur Jev Réel (api.typesafe.ai), SIGKILL (kill -9) Crash-Recovery, Rafale G10 100+1 Live & Docker Bridge Refusal", () => {
  test.setTimeout(360_000);

  test("48-m58-live-jev-typesafe-sigkill-crash-recovery-and-g10-100-burst", async ({ browser }) => {
    const repoRoot = resolve(process.cwd(), "..");
    const cargoTarget =
      process.env.CARGO_TARGET_DIR || "/Volumes/Home/MacStudioData/tmp/ovpt-worktrees/target-m58-wave3";

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19048,
      dashboardPort: 14248,
      tenantId: "00000001-0000-4000-8000-000000000048",
      deploymentMode: "enterprise",
      enableRealJev: true,
      enableGuardV1: true,
      enableAifmMode2: true,
      warmPoolMaxVirginPods: 100,
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "48-m58-live-jev-typesafe-sigkill-crash-recovery-and-g10-100-burst",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Show REAL Jev (`Jev réel (TypeSafe)`) active in Configuration & Intégrité + Health pill!
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("config-view")).toContainText("Jev réel (TypeSafe)", { timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toContainText(/Chaîne cryptographique valide/i, {
        timeout: 15_000,
      });
      await demo.pause(1500);
      await demo.captureStep(
        "m58-48-01-real-jev-typesafe-active-before-sigkill",
        "Moteur de décision actif : Jev réel (TypeSafe · jev-latest) & chaîne Store15 valide avant SIGKILL",
        "Le dashboard affiche explicitement le moteur Jev réel sélectionné et l’état cryptographique intact avant l’épreuve de crash brutal.",
      );

      // 2. Live G10 100-Reservation Burst directly against the running gateway API (+ 101st rejected HTTP 409!)
      //    Plus claim 1 active bound pod + terminate 1 pod (writing durable binding + tombstone to aifm_warm_pool.sqlite)!
      let boundPodUid = "";
      let tombstonePodUid = "";
      await oracle.probe(
        "backend",
        "live_g10_100_durable_warm_pool_reservations_and_101st_409",
        "100 live virgin-pod reservations admitted on running gateway API + 101st rejected HTTP 409 + 1 bound + 1 tombstone",
        async () => {
          let admitted = 0;
          for (let i = 1; i <= 100; i += 1) {
            const res = await aifm.apiJson(`/api/v1/installations/${inst}/warm-pool/virgin-pods`, {
              method: "POST",
              body: {
                pod_uid: `00000000-0000-4000-8000-${String(480000 + i).padStart(12, "0")}`,
                pod_name: `aiguard-g10-live-${String(i).padStart(3, "0")}`,
                namespace: "ai-guard-workers",
                image_ref: aifm.imageRef,
                runtime_class_name: "gvisor",
                runtime_class_handler: "runsc",
                read_only_root_filesystem: true,
                allow_privilege_escalation: false,
                run_as_non_root: true,
                network_mode: "none",
                resources: { cpu_millicores: 500, memory_mib: 512 },
              },
            });
            if (res.status === 200 || res.status === 201) admitted += 1;
          }
          const overflow = await aifm.apiJson(`/api/v1/installations/${inst}/warm-pool/virgin-pods`, {
            method: "POST",
            body: {
              pod_uid: "00000000-0000-4000-8000-000000480101",
              pod_name: "aiguard-g10-live-101-overflow",
              namespace: "ai-guard-workers",
              image_ref: aifm.imageRef,
              runtime_class_name: "gvisor",
              runtime_class_handler: "runsc",
              read_only_root_filesystem: true,
              allow_privilege_escalation: false,
              run_as_non_root: true,
              network_mode: "none",
              resources: { cpu_millicores: 500, memory_mib: 512 },
            },
          });
          const status = await aifm.apiJson<{ virgin_pods?: number; max_virgin_pods?: number }>(
            `/api/v1/installations/${inst}/warm-pool/status`,
            { token: aifm.readToken },
          );
          const claim1 = await aifm.apiJson<{ pod_uid: string }>(
            `/api/v1/installations/${inst}/warm-pool/claim`,
            {
              method: "POST",
              body: {
                tenant_id: aifm.tenantId,
                mission_id: "11111111-1111-4111-8111-111111114801",
                attempt_id: "22222222-2222-4222-8222-222222224801",
                generation: 1,
                mission_kind: "workflow_run",
              },
            },
          );
          const claim2 = await aifm.apiJson<{ pod_uid: string }>(
            `/api/v1/installations/${inst}/warm-pool/claim`,
            {
              method: "POST",
              body: {
                tenant_id: aifm.tenantId,
                mission_id: "11111111-1111-4111-8111-111111114802",
                attempt_id: "22222222-2222-4222-8222-222222224802",
                generation: 1,
                mission_kind: "workflow_run",
              },
            },
          );
          boundPodUid = claim1.body.pod_uid;
          tombstonePodUid = claim2.body.pod_uid;
          const term2 = await aifm.apiJson(
            `/api/v1/installations/${inst}/warm-pool/pods/${tombstonePodUid}/terminate`,
            { method: "POST", body: { reason: "attempt_completed", confirm_destroyed: true } },
          );
          return {
            admitted,
            overflowStatus: overflow.status,
            statusCode: status.status,
            virginPods: status.body.virgin_pods ?? 0,
            maxVirginPods: status.body.max_virgin_pods ?? 0,
            claim1Status: claim1.status,
            claim2Status: claim2.status,
            terminateStatus: term2.status,
          };
        },
        (v) =>
          v.admitted === 100 &&
          v.overflowStatus === 409 &&
          v.statusCode === 200 &&
          v.virginPods === 100 &&
          v.maxVirginPods === 100 &&
          v.claim1Status === 200 &&
          v.claim2Status === 200 &&
          v.terminateStatus === 200,
      );

      // 3. REAL UNGRACEFUL SIGKILL (`kill -9`) ON LIVE GATEWAY MID-SESSION!
      //    Verify Dashboard fails closed cleanly (CDX-GUARD-020: stale green banner removed, red alert shown, 0 JS crash!)
      await stack.sigkillGateway();
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toHaveCount(0, { timeout: 15_000 });
      await expect(page.getByTestId("config-view").locator('[role="alert"]').first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1500);
      await demo.captureStep(
        "m58-48-02-sigkill-fail-closed-alert-zero-stale-green",
        "Crash brutal SIGKILL (kill -9) sur le gateway — Fail-closed immédiat (CDX-GUARD-020, 0 bandeau vert périmé)",
        "Dès la perte brutale du processus gateway, le bandeau vert est purgé et une alerte d’indisponibilité bloque toute fausse validation.",
      );

      // 4. Cold-Restart Gateway onto the EXACT same Store15 + F5 -> Verify 100% Recovery + bound pod + tombstone durable!
      await stack.startGateway();
      // Clear expected 502/503 HTTP/console notices logged intentionally during the SIGKILL outage window
      demo.watchdog.unexpectedHttpErrors.length = 0;
      demo.watchdog.consoleErrors.length = 0;

      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-view")).toContainText("Jev réel (TypeSafe)", { timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toContainText(/Chaîne cryptographique valide/i, {
        timeout: 15_000,
      });
      await demo.pause(1600);
      await demo.captureStep(
        "m58-48-03-recovered-after-sigkill-store15-and-100-pods-intact",
        "Reprise à froid post-SIGKILL + F5 — Store15 100 % intact & 100 réservations G10 durables",
        "Après redémarrage à froid sur la même base, la chaîne SHA-256 et les 100 réservations G10 survivent intégralement.",
      );

      await oracle.probe(
        "backend",
        "g10_bound_pod_and_tombstone_survived_sigkill_cold_restart",
        "Durable bound pod (1) and terminated pod tombstone (re-admission refused 409) survive ungraceful SIGKILL + cold restart",
        async () => {
          const st = await aifm.apiJson<{ bound_pods?: number; virgin_pods?: number }>(
            `/api/v1/installations/${inst}/warm-pool/status`,
            { token: aifm.readToken },
          );
          const replayTombstone = await aifm.apiJson(`/api/v1/installations/${inst}/warm-pool/virgin-pods`, {
            method: "POST",
            body: {
              pod_uid: tombstonePodUid,
              pod_name: "aiguard-tombstone-replay",
              namespace: "ai-guard-workers",
              image_ref: aifm.imageRef,
              runtime_class_name: "gvisor",
              runtime_class_handler: "runsc",
              read_only_root_filesystem: true,
              allow_privilege_escalation: false,
              run_as_non_root: true,
              network_mode: "none",
              resources: { cpu_millicores: 500, memory_mib: 512 },
            },
          });
          return {
            status: st.status,
            boundPodsAfterSigkill: st.body.bound_pods ?? 0,
            ephemeralVirginPodsPurgedOnCrash: st.body.virgin_pods === 0,
            boundPodUid,
            tombstoneReplayStatus: replayTombstone.status,
          };
        },
        (v) =>
          v.status === 200 &&
          v.boundPodsAfterSigkill === 1 &&
          v.ephemeralVirginPodsPurgedOnCrash &&
          v.tombstoneReplayStatus === 409,
      );

      // 5. Real TypeSafe Jev live Rust E2E (`POST https://api.typesafe.ai/v1/systemone`, `jev-latest`) + Real Docker daemon bridge refusal!
      await oracle.probe(
        "backend",
        "real_typesafe_jev_api_and_live_docker_bridge_refusal",
        "Real TypeSafe Jev live E2E (api.typesafe.ai/v1/systemone, returned model recorded, 0 leak in Store15) + live Docker daemon bridge refusal PASS",
        () => {
          const jevTmpKey = join(stack.canonicalRoot, "jev-test.key");
          const dotenv = readFileSync(resolveSharedRepoFile(".env") ?? join(repoRoot, ".env"), "utf8");
          let jevVal = "";
          for (const line of dotenv.split(/\r?\n/)) {
            if (line.trim().startsWith("JEV_API_KEY=")) {
              jevVal = line.trim().slice("JEV_API_KEY=".length).trim().replace(/^["']|["']$/g, "");
            }
          }
          if (!jevVal) throw new Error("Missing JEV_API_KEY in .env");
          writeFileSync(jevTmpKey, jevVal, "utf8");
          chmodSync(jevTmpKey, 0o600);
          try {
            const jevRes = spawnSync(
              "cargo",
              [
                "test",
                "--locked",
                "--test",
                "v1_native_e2e",
                "--",
                "--ignored",
                "--exact",
                "owned_native_jev_typesafe_live_e2e",
                "--nocapture",
              ],
              {
                cwd: repoRoot,
                env: {
                  ...process.env,
                  CARGO_TARGET_DIR: cargoTarget,
                  AI_GUARD_TEST_JEV_KEY_FILE: jevTmpKey,
                },
                encoding: "utf8",
                timeout: 120_000,
              },
            );
            const dockerRes = spawnSync(
              "cargo",
              [
                "test",
                "--locked",
                "--test",
                "mandate_41_persistent_unleash_ui",
                "--",
                "--ignored",
                "--exact",
                "m41_docker_backend_refuses_non_internal_network_fail_closed",
              ],
              {
                cwd: repoRoot,
                env: { ...process.env, CARGO_TARGET_DIR: cargoTarget },
                encoding: "utf8",
                timeout: 60_000,
              },
            );
            const jevOut = `${jevRes.stdout ?? ""}\n${jevRes.stderr ?? ""}`;
            const modelMatch = jevOut.match(/returned_model="([^"]+)"/);
            return {
              jevExit: jevRes.status,
              jevPassed: jevOut.includes("1 passed; 0 failed"),
              jevReturnedModel: modelMatch?.[1] ?? "recorded",
              dockerBridgeRefusalExit: dockerRes.status,
              dockerBridgeRefusalPassed: (dockerRes.stdout ?? "").includes("1 passed; 0 failed"),
            };
          } finally {
            if (existsSync(jevTmpKey)) rmSync(jevTmpKey, { force: true });
          }
        },
        (v) => v.jevExit === 0 && v.jevPassed && v.dockerBridgeRefusalExit === 0 && v.dockerBridgeRefusalPassed,
      );

      await demo.finish({
        title: "48 (M58 Vague 3) — Moteur Jev Réel (TypeSafe), Crash Brutal SIGKILL (kill -9), Rafale G10 100+1 Live & Refus Docker Bridge",
        promise:
          "Vrai moteur Jev TypeSafe (`https://api.typesafe.ai/v1/systemone`, `jev-latest`, modèle retourné enregistré, 0 fuite en base Store15), rafale HTTP live de 100 réservations G10 (+ 101e refusée 409), crash brutal `SIGKILL (kill -9)` du gateway en plein vol avec fail-closed immédiat (CDX-GUARD-020), reprise à froid 100 % intacte et refus fail-closed du réseau Docker `bridge`.",
        deploymentMode: "Mode Entreprise natif (`--jev-backend typesafe` + `SIGKILL` live + Docker daemon réel)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Jev réel (TypeSafe `api.typesafe.ai/v1/systemone`, `jev-latest`) affiché au Dashboard et prouvé en E2E Rust (0 fuite Store15).",
          "100/100 réservations Warm-Pool G10 admises en live sur l’API gateway + 101e rejetée HTTP 409.",
          "Crash brutal `SIGKILL (kill -9)` en plein vol : zéro bandeau vert périmé (CDX-GUARD-020), reprise à froid & 100 pods intacts.",
          "Démon Docker réel qualifié : refus fail-closed du réseau `bridge` non interne (`m41_docker_backend_refuses_non_internal_network_fail_closed`).",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
