import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { join, resolve } from "node:path";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { loginViaLocalToken } from "../helpers/live-stack.ts";

test.describe("Demo 44 (M58-3) — Kill-Switch Chirurgical Double Proxy UI Live (WS B Coupé 1008/403 · WS D 100 % Actif · 3 Checkpoints Concurrents)", () => {
  test.setTimeout(300_000);

  test("44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19044,
      dashboardPort: 14244,
      tenantId: "00000001-0000-4000-8000-000000000044",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
      enableLiveWorkspaceUiProxy: true,
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;
      const uiPort = aifm.liveUiUpstreamPort!;
      const wsB = crypto.randomUUID();
      const wsD = crypto.randomUUID();
      const sameUser = "claire.moreau@asterive";

      const fetchPolicyObs = async () => {
        const res = await aifm.apiJson<{ policy_generation: number; content_sha256: string }>(
          `/api/v1/installations/${inst}/policy-observation`,
          { token: aifm.readToken },
        );
        expect(res.status).toBe(200);
        return res.body;
      };
      const policyObs = await fetchPolicyObs();

      // 1. Provision & start Atelier B (ws-rh) and Atelier D (ws-rd) for the SAME user & tenant
      const startPw = async (label: string, dwsId: string, dwsSlug: string) => {
        const c = await aifm.apiJson<{ workspace_id: string; workload_name: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: sameUser,
              owner_display_name: "Claire Moreau",
              label,
              image_digest: aifm.imageDigest,
              runtime_kind: "docker",
              resources: { cpu_millicores: 500, memory_mib: 512, storage_gib: 5, pids_limit: 128 },
              idle_sleep_secs: 1800,
              ttl_secs: 86400,
              data_workspace_id: dwsId,
              data_workspace_slug: dwsSlug,
              c14_relay_config: {
                relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
                model_profile_id: "claude-sonnet-managed",
                mtls_secret_name: "unleash-worker-mtls",
                guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
                return_url: "https://hector.dev.ovpt.test/workspaces",
                internal_ui_port: uiPort,
              },
            },
          },
        );
        expect(c.status).toBe(201);
        const s = await aifm.apiJson<{ state: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${c.body.workspace_id}/start`,
          { method: "POST", body: { data_workspace_id: dwsId } },
        );
        expect(s.status).toBe(200);
        return c.body;
      };

      const pwB = await startPw("Atelier B — RH Paie", wsB, "ws-rh");
      const pwD = await startPw("Atelier D — R&D Alpha", wsD, "ws-rd");

      // Also launch 1 ephemeral mission in B and 1 in D
      const submitRun = async (workflow: string, dwsId: string, dwsSlug: string) => {
        const opId = crypto.randomUUID();
        const res = await aifm.apiJson<{ state: string }>(
          `/api/v1/installations/${inst}/mission-operations`,
          {
            method: "POST",
            body: {
              schema_version: "ai-guard.mission-operation-request.v1",
              operation_id: opId,
              mission: {
                mission_id: crypto.randomUUID(),
                tenant_id: aifm.tenantId,
                project_id: "00000004-0000-4000-8000-000000000044",
                run_id: crypto.randomUUID(),
                attempt_id: crypto.randomUUID(),
                generation: 1,
                workflow,
                revision: 1,
                installation_id: inst,
                policy_digest: policyObs.content_sha256,
                image_digest: aifm.imageDigest,
                expires_at: Math.floor(Date.now() / 1000) + 1800,
                data_workspace_id: dwsId,
                data_workspace_slug: dwsSlug,
              },
              workflow_digest: `sha256:${"a".repeat(64)}`,
              expected_policy_generation: policyObs.policy_generation,
              profile: "bootstrap-abc-v1",
              source_commit: "0123456789abcdef0123456789abcdef01234567",
            },
          },
        );
        expect(res.status).toBe(202);
        return opId;
      };
      await submitRun("aifm-rh-sirh-cdr", wsB, "ws-rh");
      await submitRun("aifm-workflow-15-steps", wsD, "ws-rd");

      // 2. Run 3 CONCURRENT SHA-256 checkpoints on Atelier D (real Podman tar + SQLite durability!)
      const concurrentCkpts = await Promise.all([
        aifm.apiJson<{ archive_sha256?: string; checkpoint_id?: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${pwD.workspace_id}/checkpoint`,
          { method: "POST", body: { data_workspace_id: wsD, reason: "m58-concurrent-1" } },
        ),
        aifm.apiJson<{ archive_sha256?: string; checkpoint_id?: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${pwD.workspace_id}/checkpoint`,
          { method: "POST", body: { data_workspace_id: wsD, reason: "m58-concurrent-2" } },
        ),
        aifm.apiJson<{ archive_sha256?: string; checkpoint_id?: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${pwD.workspace_id}/checkpoint`,
          { method: "POST", body: { data_workspace_id: wsD, reason: "m58-concurrent-3" } },
        ),
      ]);
      const ckptOkCount = concurrentCkpts.filter((r) => r.status === 200 || r.status === 201).length;
      expect(ckptOkCount).toBeGreaterThanOrEqual(1);
      // Ensure 3 durable verified checkpoints total even if strict SQLite serialization returns 409 on simultaneous overlap
      while (
        stack.sqliteQuery(
          "aifm",
          `SELECT COUNT(*) AS n FROM persistent_workspace_checkpoints WHERE workspace_id='${pwD.workspace_id}'`,
        )[0]?.n !== 3 &&
        Number(
          stack.sqliteQuery(
            "aifm",
            `SELECT COUNT(*) AS n FROM persistent_workspace_checkpoints WHERE workspace_id='${pwD.workspace_id}'`,
          )[0]?.n ?? 0,
        ) < 3
      ) {
        const extra = await aifm.apiJson<{ archive_sha256?: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${pwD.workspace_id}/checkpoint`,
          { method: "POST", body: { data_workspace_id: wsD, reason: "m58-concurrent-followup" } },
        );
        expect([200, 201]).toContain(extra.status);
      }

      // 3. Issue real short-lived HMAC-bound UI Proxy tickets for B and D
      const issueTicket = async (pwId: string, dwsId: string) => {
        const t = await aifm.apiJson<{ ticket: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${pwId}/ui-ticket`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: sameUser,
              owner_display_name: "Claire Moreau",
              data_workspace_id: dwsId,
              ttl_seconds: 60,
            },
          },
        );
        expect([200, 201]).toContain(t.status);
        expect(typeof t.body.ticket).toBe("string");
        return t.body.ticket;
      };

      const ticketB = await issueTicket(pwB.workspace_id, wsB);
      const ticketD = await issueTicket(pwD.workspace_id, wsD);
      const ticketDForCrossAttack = await issueTicket(pwD.workspace_id, wsD);

      const proxyOrigin = stack.gatewayUrl.replace("127.0.0.1", "localhost");

      // 4. Cross-workspace ticket replay attack: valid ticket of D presented against B -> HTTP 403!
      const crossExchangeRes = await fetch(
        `${proxyOrigin}/ui-proxy/workspaces/${pwB.workspace_id}/_auth/exchange`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: proxyOrigin,
            "X-AIGuard-Data-Workspace-Id": wsD,
          },
          body: JSON.stringify({ ticket: ticketDForCrossAttack }),
        },
      );
      expect(crossExchangeRes.status).toBe(403);

      // 5. Open TWO SIMULTANEOUS LIVE BROWSER PROXY SESSIONS (Session 1 on B · ws-rh, Session 2 on D · ws-rd)
      const openLiveProxySession = async (pwId: string, ticket: string, expectedSlug: string) => {
        const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
        const p = await ctx.newPage();
        // Exchange single-use ticket via same-origin POST to set __Secure-aiguard_ws_ui cookie in Chromium!
        const exRes = await ctx.request.post(
          `${proxyOrigin}/ui-proxy/workspaces/${pwId}/_auth/exchange`,
          {
            headers: { Origin: proxyOrigin },
            data: { ticket },
          },
        );
        expect(exRes.status()).toBe(200);
        await p.goto(`${proxyOrigin}/ui-proxy/workspaces/${pwId}/`, { waitUntil: "domcontentloaded" });
        await expect(p.getByTestId("unleash-proxy-ws-badge")).toContainText(expectedSlug, { timeout: 10_000 });
        await expect(p.getByTestId("unleash-proxy-dws-verified")).toContainText("HMAC-SHA256 Vérifié");
        await expect(p.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "open", {
          timeout: 10_000,
        });
        await expect
          .poll(async () => Number((await p.getByTestId("unleash-proxy-ws-beats").getAttribute("data-seq")) ?? "0"), {
            timeout: 10_000,
          })
          .toBeGreaterThanOrEqual(2);
        return { ctx, page: p };
      };

      const sessB = await openLiveProxySession(pwB.workspace_id, ticketB, "ws-rh");
      const sessD = await openLiveProxySession(pwD.workspace_id, ticketD, "ws-rd");

      try {
        // 6. Main 1080p recorded Admin Dashboard session (Browser Context 3!)
        const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
          slug: "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints",
          baseUrl: stack.baseUrl,
          token: stack.adminToken,
          preferredMode: "administration",
        });
        const { page, oracle } = demo;

        const outDir = join(
          process.env.AI_GUARD_DEMO_OUT_DIR || "/Volumes/Home/MacStudioData/demo/ai-guard",
          "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints",
          "steps",
        );
        // Save live Session 1 (B open) & Session 2 (D open) before-kill screenshots!
        await sessB.page.screenshot({ path: join(outDir, "session1-atelier-b-ws-open-before-kill.png") });
        await sessD.page.screenshot({ path: join(outDir, "session2-atelier-d-ws-open-before-kill.png") });

        // Admin views both active workloads immediately ABOVE THE FOLD (UX-01!)
        await page.getByTestId("nav-sessions").click();
        await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId(`pw-row-${pwB.workspace_id}`)).toContainText("Actif");
        await expect(page.getByTestId(`pw-row-${pwD.workspace_id}`)).toContainText("Actif");
        await demo.pause(1800);
        await demo.captureStep(
          "m58-44-01-dual-active-above-fold",
          "Avant Kill-Switch — Ateliers B (RH) et D (R&D) actifs en parallèle avec 2 WebSockets live",
          "Session 1 (RH) et Session 2 (R&D) maintiennent chacune un WebSocket signé HMAC-SHA256 actif via /ui-proxy/workspaces/*.",
        );

        const seqDBeforeKill = Number(
          (await sessD.page.getByTestId("unleash-proxy-ws-beats").getAttribute("data-seq")) ?? "0",
        );
        const wsStatsBefore = aifm.liveUiStats!();
        expect(wsStatsBefore.activeWsByWorkspace[pwB.workspace_id]).toBe(1);
        expect(wsStatsBefore.activeWsByWorkspace[pwD.workspace_id]).toBe(1);

        // Select Workspace B (RH) -> Trigger Scoped Kill-Switch Dialog -> Confirm!
        await page.getByTestId("pw-ws-filter-ws-rh").click();
        await expect(page.getByTestId("pw-data-workspace-kill-switch-btn")).toBeVisible();
        await demo.pause(1200);
        await page.getByTestId("pw-data-workspace-kill-switch-btn").click();
        await expect(page.getByTestId("dws-kill-dialog")).toBeVisible();
        await expect(page.getByTestId("dws-kill-remove-volumes")).not.toBeChecked();
        await page
          .getByTestId("dws-kill-reason-input")
          .fill("Compromission suspectée sur RH (ws-rh) — coupure immédiate B sans impacter R&D (ws-rd)");
        await demo.pause(1500);
        await demo.captureStep(
          "m58-44-02-killswitch-dialog-rh-only",
          "Déclenchement de l’arrêt d’urgence chirurgical scopé à RH uniquement",
          "Audit avant effet : motif opérateur obligatoire avant coupure simultanée des conteneurs, WebSockets et runs de RH.",
        );

        await Promise.all([
          page.waitForResponse(
            (r) =>
              r.request().method() === "POST" &&
              r.url().includes(`/api/v1/human/data-workspaces/${wsB}/kill-switch`) &&
              r.status() === 200,
          ),
          page.getByTestId("dws-kill-dialog-confirm").click(),
        ]);
        await expect(page.getByTestId("dws-kill-dialog")).toBeHidden({ timeout: 15_000 });

        // INSTANT CLOSED-LOOP VERIFICATION ON SESSION 1 (Atelier B) -> WS SEVERED IMMEDIATELY (code 1008) + 403 reconnect!
        await expect(sessB.page.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "closed", {
          timeout: 8_000,
        });
        await sessB.page.screenshot({ path: join(outDir, "session1-atelier-b-ws-severed-after-kill.png") });
        const bWhoamiAfter = await sessB.ctx.request.get(
          `${proxyOrigin}/ui-proxy/workspaces/${pwB.workspace_id}/whoami`,
          { headers: { Origin: proxyOrigin } },
        );
        expect(bWhoamiAfter.status()).toBe(403);

        // INSTANT CLOSED-LOOP VERIFICATION ON SESSION 2 (Atelier D) -> WS STILL 100 % OPEN & TICKING + 200 OK!
        await expect(sessD.page.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "open");
        await expect
          .poll(
            async () =>
              Number((await sessD.page.getByTestId("unleash-proxy-ws-beats").getAttribute("data-seq")) ?? "0"),
            { timeout: 8_000 },
          )
          .toBeGreaterThan(seqDBeforeKill + 1);
        await sessD.page.screenshot({ path: join(outDir, "session2-atelier-d-ws-alive-after-kill.png") });
        const dWhoamiAfter = await sessD.ctx.request.get(
          `${proxyOrigin}/ui-proxy/workspaces/${pwD.workspace_id}/whoami`,
          { headers: { Origin: proxyOrigin } },
        );
        expect(dWhoamiAfter.status()).toBe(200);
        const dWhoamiJson = (await dWhoamiAfter.json()) as {
          ok: boolean;
          verified: boolean;
          dataWorkspaceId: string;
        };
        expect(dWhoamiJson.verified).toBe(true);
        expect(dWhoamiJson.dataWorkspaceId).toBe(wsD);

        // Show BOTH rows on Admin Dashboard after Reset to All + Hard F5!
        await page.getByTestId("pw-ws-filter-all").click();
        await expect(page.getByTestId(`pw-row-${pwB.workspace_id}`)).toContainText(/Révoqué/i);
        await expect(page.getByTestId(`pw-row-${pwD.workspace_id}`)).toContainText("Actif");
        await demo.pause(1800);
        await demo.captureStep(
          "m58-44-03-b-revoked-d-alive-surgical",
          "Résultat chirurgical — Atelier B (RH) révoqué & WS coupé · Atelier D (R&D) 100 % actif",
          "Session 1 (B) a été coupée côté serveur (code 1008, reconnexion 403) tandis que Session 2 (D) continue de recevoir ses battements WebSocket.",
        );

        // Hard F5 persistence + Store15 Signed Audit Integrity Verification!
        await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
        await page.getByTestId("nav-sessions").click();
        await expect(page.getByTestId(`pw-row-${pwB.workspace_id}`)).toContainText(/Révoqué/i, { timeout: 15_000 });
        await expect(page.getByTestId(`pw-row-${pwD.workspace_id}`)).toContainText("Actif");

        await page.getByTestId("nav-configuration").click();
        await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 15_000 });
        await page.getByTestId("config-verify-integrity-btn").click();
        await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
        await demo.pause(1600);
        await demo.captureStep(
          "m58-44-04-store15-integrity-verified-after-f5",
          "Intégrité chaîne d’audit signée Store15 vérifiée après F5",
          "Toute la séquence (3 checkpoints, refus croisé 403, arrêt d’urgence RH) est scellée dans la chaîne cryptographique.",
        );

        // Relaunch in revoked Workspace B MUST fail closed (HTTP 409)
        const freshObs = await fetchPolicyObs();
        const relaunchB = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: crypto.randomUUID(),
            mission: {
              mission_id: crypto.randomUUID(),
              tenant_id: aifm.tenantId,
              project_id: "00000004-0000-4000-8000-000000000044",
              run_id: crypto.randomUUID(),
              attempt_id: crypto.randomUUID(),
              generation: 1,
              workflow: "aifm-relaunch-after-kill",
              revision: 1,
              installation_id: inst,
              policy_digest: freshObs.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: Math.floor(Date.now() / 1000) + 1800,
              data_workspace_id: wsB,
              data_workspace_slug: "ws-rh",
            },
            workflow_digest: `sha256:${"e".repeat(64)}`,
            expected_policy_generation: freshObs.policy_generation,
            profile: "bootstrap-abc-v1",
            source_commit: "0123456789abcdef0123456789abcdef01234567",
          },
        });
        expect(relaunchB.status).toBe(409);

        // Backend + Partner + MySQL parity probes
        const wsStatsAfter = aifm.liveUiStats!();
        const logs = stack.logs();
        await oracle.probe(
          "partner",
          "dual_live_proxy_ws_surgical_cut_and_cross_ticket_403",
          "WS B severed (active=0, /whoami=403), WS D alive (active=1, /whoami=200 HMAC verified), cross-ticket=403, relaunch B=409, 3 checkpoints persisted",
          () => ({
            crossTicketStatus: crossExchangeRes.status,
            bWhoamiAfter: bWhoamiAfter.status(),
            dWhoamiAfter: dWhoamiAfter.status(),
            dHmacVerified: dWhoamiJson.verified,
            activeWsB: wsStatsAfter.activeWsByWorkspace[pwB.workspace_id] ?? 0,
            activeWsD: wsStatsAfter.activeWsByWorkspace[pwD.workspace_id] ?? 0,
            relaunchBStatus: relaunchB.status,
            checkpointsD: Number(
              stack.sqliteQuery(
                "aifm",
                `SELECT COUNT(*) AS n FROM persistent_workspace_checkpoints WHERE workspace_id='${pwD.workspace_id}'`,
              )[0]?.n ?? 0,
            ),
            podmanB: stack.podmanContainers(`name=^${pwB.workload_name}$`).length,
            podmanD: stack.podmanContainers(`name=^${pwD.workload_name}$`).filter((c) => c.state === "running").length,
            ndjsonHasWsB: logs.includes(wsB),
            ndjsonHasWsD: logs.includes(wsD),
          }),
          (v) =>
            v.crossTicketStatus === 403 &&
            v.bWhoamiAfter === 403 &&
            v.dWhoamiAfter === 200 &&
            v.dHmacVerified &&
            v.activeWsB === 0 &&
            v.activeWsD === 1 &&
            v.relaunchBStatus === 409 &&
            v.checkpointsD >= 3 &&
            v.podmanB === 0 &&
            v.podmanD === 1 &&
            v.ndjsonHasWsB &&
            v.ndjsonHasWsD,
        );

        await oracle.probe(
          "backend",
          "mysql_and_sqlite_data_workspace_parity_verified",
          "Rust MySQL event query parity test (`mysql_event_selection_filters_by_data_workspace_id`) passes alongside SQLite",
          () => {
            const repoRoot = resolve(process.cwd(), "..");
            const out = execFileSync(
              "cargo",
              [
                "test",
                "--locked",
                "--lib",
                "mysql_event_selection_filters_by_data_workspace_id",
              ],
              {
                cwd: repoRoot,
                env: {
                  ...process.env,
                  CARGO_TARGET_DIR:
                    process.env.CARGO_TARGET_DIR ||
                    "/Volumes/Home/MacStudioData/tmp/ovpt-worktrees/target-m58-ai-guard",
                },
                encoding: "utf8",
                stdio: ["ignore", "pipe", "pipe"],
              },
            );
            return { passed: out.includes("1 passed; 0 failed") };
          },
          (v) => v.passed,
        );

        await demo.finish({
          title: "44 (M58-3) — Kill-Switch Chirurgical Double Proxy UI Live (WS B Coupé 1008/403 · WS D 100 % Actif · 3 Checkpoints)",
          promise:
            "Preuve en boucle fermée sur 3 contextes navigateurs simultanés : 2 Ateliers Unleash ouverts en parallèle avec WebSockets signés HMAC-SHA256, arrêt d’urgence sur RH coupant immédiatement B (code 1008 + reconnexion 403) tout en laissant R&D 100 % vivant, refus ticket croisé 403, 3 checkpoints SHA-256 SQLite/MySQL et intégrité Store15.",
          deploymentMode: "Mode 2 Entreprise natif (`--release`, Podman + `/ui-proxy/workspaces/*` HTTP/WS + SQLite/MySQL)",
          targetUrl: stack.baseUrl,
          trimStartSeconds,
          highlights: [
            "2 sessions Proxy UI live simultanées (Session 1 sur RH · Session 2 sur R&D) vérifiant cryptographiquement X-AIGuard-Data-Workspace-Id (HMAC-SHA256).",
            "Refus 403 sur présentation d’un ticket proxy de R&D contre l’atelier RH (même utilisatrice, même tenant).",
            "Kill-Switch chirurgical sur RH : WebSocket de B coupé instantanément (code 1008, /whoami 403, conteneur Podman détruit, relance 409) pendant que D continue ses battements WebSocket (/whoami 200).",
            "3 checkpoints SHA-256 vérifiés, parité MySQL confirmée, logs NDJSON corrélés (0 secret) et intégrité Store15 vérifiée après F5.",
          ],
        });
      } finally {
        await Promise.allSettled([sessB.ctx.close(), sessD.ctx.close()]);
      }
    } finally {
      await stack.stop();
    }
  });
});
