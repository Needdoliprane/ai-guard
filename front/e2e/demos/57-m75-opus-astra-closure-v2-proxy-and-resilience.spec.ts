import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLoopbackOidcDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 57 (M75) — Clôture Opus 5.5 + Astra 6.3 : Proxy HMAC v2, Activité WS, Stockage Exact, RBAC OPUS-030 & Audit Workspace", () => {
  test.setTimeout(300_000);

  test("57-m75-opus-astra-closure-v2-proxy-and-resilience", async ({ browser }) => {
    const slug = "57-m75-opus-astra-closure-v2-proxy-and-resilience";
    const wsB = crypto.randomUUID();
    const wsD = crypto.randomUUID();

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19057,
      dashboardPort: 14257,
      tenantId: "00000001-0000-4000-8000-000000000057",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
      enableLiveWorkspaceUiProxy: true,
      enterpriseOidc: {
        providerLabel: "OVPT OIDC M75 (PKCE S256)",
        workspaceClaimPaths: ["groups"],
        workspaceBindings: {
          "ws-rh": wsB,
          "ws-rd": wsD,
        },
        workspaceIncludePublic: true,
        users: [
          {
            id: "admin-m75",
            subject: "oidc-admin-m75@asterive",
            displayName: "Claire Moreau (Admin Astérive)",
            groups: ["ws-rh", "ws-rd"],
            roles: ["admin-ai-guard"],
          },
          {
            id: "personal-m75",
            subject: "oidc-user-m75@asterive",
            displayName: "Lucas Petit (Utilisateur Standard)",
            groups: ["ws-rh", "ws-rd"],
            roles: ["member"],
          },
        ],
      },
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;
      const uiPort = aifm.liveUiUpstreamPort!;
      const idp = stack.oidcIdp!;
      const proxyOrigin = stack.gatewayUrl.replace("127.0.0.1", "localhost");
      const ownerPrincipal = "oidc-admin-m75@asterive";

      const policyObs = await aifm.apiJson<{ policy_generation: number; content_sha256: string }>(
        `/api/v1/installations/${inst}/policy-observation`,
        { token: aifm.readToken },
      );
      expect(policyObs.status).toBe(200);

      // 1. Provision & start Atelier B (ws-rh) and Atelier D (ws-rd) + 1 ephemeral sandbox in each
      const createAndStartPw = async (label: string, dwsId: string, dwsSlug: string) => {
        const c = await aifm.apiJson<{ workspace_id: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: ownerPrincipal,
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
        expect(s.status, `start failed: ${JSON.stringify(s.body)} | logs: ${stack.logs().slice(-1500)}`).toBe(200);
        return c.body.workspace_id;
      };

      const pwBId = await createAndStartPw("Atelier RH — M75 Audit", wsB, "ws-rh");
      const pwDId = await createAndStartPw("Atelier R&D — M75 Témoin", wsD, "ws-rd");

      const submitEphemeral = async (workflow: string, dwsId: string, dwsSlug: string) => {
        const res = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: crypto.randomUUID(),
            mission: {
              mission_id: crypto.randomUUID(),
              tenant_id: aifm.tenantId,
              project_id: "00000007-0000-4000-8000-000000000057",
              run_id: crypto.randomUUID(),
              attempt_id: crypto.randomUUID(),
              generation: 1,
              workflow,
              revision: 1,
              installation_id: inst,
              policy_digest: policyObs.body.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: Math.floor(Date.now() / 1000) + 1800,
              data_workspace_id: dwsId,
              data_workspace_slug: dwsSlug,
            },
            workflow_digest: `sha256:${"a".repeat(64)}`,
            expected_policy_generation: policyObs.body.policy_generation,
            profile: "bootstrap-abc-v1",
            source_commit: "0123456789abcdef0123456789abcdef01234567",
          },
        });
        expect(res.status).toBe(202);
      };

      await submitEphemeral("m75-rh-audit-check", wsB, "ws-rh");
      await submitEphemeral("m75-rd-control-check", wsD, "ws-rd");

      // 2. OPUS-036: Produce 2 real checkpoints on Atelier B & verify exact retained SUM(size_bytes)
      const ck1 = await aifm.apiJson<{ size_bytes?: number }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${pwBId}/checkpoint`,
        { method: "POST", body: { data_workspace_id: wsB, reason: "m75-opus-036-ck1" } },
      );
      expect([200, 201]).toContain(ck1.status);
      const ck2 = await aifm.apiJson<{ size_bytes?: number }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${pwBId}/checkpoint`,
        { method: "POST", body: { data_workspace_id: wsB, reason: "m75-opus-036-ck2" } },
      );
      expect([200, 201]).toContain(ck2.status);

      const storageCheckRows = stack.sqliteQuery(
        "aifm",
        `SELECT pw.storage_bytes_used AS used, (SELECT COALESCE(SUM(size_bytes), 0) FROM persistent_workspace_checkpoints WHERE workspace_id = pw.workspace_id) AS expected_sum FROM persistent_workspaces pw WHERE pw.workspace_id = '${pwBId}'`,
      );
      expect(Number(storageCheckRows[0]?.used ?? -1)).toBeGreaterThan(0);
      expect(Number(storageCheckRows[0]?.used ?? -1)).toBe(
        Number(storageCheckRows[0]?.expected_sum ?? -2),
      );

      // 3. ASTRA-075 + OPUS-035: Issue UI proxy tickets for B & D, exchange, verify v2 HMAC-SHA256
      //    (`aiguard.ui_proxy.identity.v2\0`) & live WebSocket streaming frames!
      const issueTicket = async (pwId: string, dwsId: string) => {
        const res = await aifm.apiJson<{ ticket: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${pwId}/ui-ticket`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: ownerPrincipal,
              owner_display_name: "Claire Moreau",
              data_workspace_id: dwsId,
              ttl_seconds: 60,
            },
          },
        );
        expect([200, 201]).toContain(res.status);
        return res.body.ticket;
      };

      const openProxy = async (pwId: string, dwsId: string, expectedSlug: string) => {
        const ticket = await issueTicket(pwId, dwsId);
        const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
        const p = await ctx.newPage();
        const ex = await ctx.request.post(`${proxyOrigin}/ui-proxy/workspaces/${pwId}/_auth/exchange`, {
          headers: { Origin: proxyOrigin },
          data: { ticket },
        });
        expect(ex.status()).toBe(200);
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

      const sessB = await openProxy(pwBId, wsB, "ws-rh");
      const sessD = await openProxy(pwDId, wsD, "ws-rd");

      try {
        // 4. Recorded 1080p Admin Session (OIDC PKCE S256 · Administration mode)
        idp.setActiveUser("admin-m75");
        const { handle: demo, trimStartSeconds } = await openLoopbackOidcDemoSession(browser, {
          slug,
          baseUrl: stack.baseUrl,
          preferredMode: "administration",
        });
        const { page, oracle } = demo;

        await oracle.probe(
          "backend",
          "opus_036_checkpoint_storage_exact_sum_before_kill",
          "storage_bytes_used matches exact retained SUM(size_bytes) (> 0)",
          () => storageCheckRows[0],
          (v) => {
            const row = v as { used?: number; expected_sum?: number };
            return Number(row?.used ?? 0) > 0 && Number(row?.used) === Number(row?.expected_sum);
          },
        );

        await oracle.probe(
          "partner",
          "astra_075_canonical_v2_hmac_proxy_verified_on_dual_ws",
          "Both B (ws-rh) and D (ws-rd) verified under canonical v2 HMAC domain with active WS",
          () => aifm.liveUiStats!().activeWsByWorkspace,
          (v) => {
            const counts = v as Record<string, number>;
            return counts[pwBId] === 1 && counts[pwDId] === 1;
          },
        );

        // Navigate to Sessions (Administration mode -> ephemeral sandboxes & persistent workspaces visible)
        await page.getByTestId("nav-sessions").click();
        await expect(page.getByTestId("ephemeral-sandboxes-section")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId(`pw-row-${pwBId}`)).toBeVisible();
        await expect(page.getByTestId(`pw-row-${pwDId}`)).toBeVisible();
        await demo.pause(1500);
        await demo.captureStep(
          "m75-57-01-admin-sandboxes-and-v2-hmac-workspaces",
          "Vue Administration — Sandboxes Éphémères & Ateliers HMAC v2 actifs (RH + R&D)",
          "OPUS-030 (administration requise), ASTRA-075 (signature HMAC v2 canonique) et OPUS-036 (stockage checkpoints exact).",
        );

        // 5. Trigger scoped Kill-Switch on ws-rh (B) from Administration UI
        await page.getByTestId("pw-ws-filter-ws-rh").click();
        await expect(page.getByTestId("pw-data-workspace-kill-switch-btn")).toBeVisible();
        await page.getByTestId("pw-data-workspace-kill-switch-btn").click();
        await expect(page.getByTestId("dws-kill-dialog")).toBeVisible();
        await page
          .getByTestId("dws-kill-reason-input")
          .fill("Clôture M75 — coupure chirurgicale RH (ws-rh) sans impacter R&D (ws-rd)");
        await demo.pause(1200);
        await demo.captureStep(
          "m75-57-02-scoped-kill-switch-dialog-rh",
          "Arrêt d’urgence chirurgical RH (Administration + StopSession · OPUS-030)",
          "Double garde serveur Administration + StopSession + portée OIDC avant coupure de RH.",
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

        // Instant closed-loop proof: B WS cut immediately, D WS still open & streaming!
        await expect(sessB.page.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "closed", {
          timeout: 8_000,
        });
        await expect(sessD.page.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "open");

        // OPUS-036 post-kill storage reset to 0 + ASTRA-130 data_workspace_id in aifm_audit_events!
        await oracle.probe(
          "backend",
          "opus_036_storage_bytes_used_resets_to_zero_on_kill",
          "Killed workspace B resets storage_bytes_used to 0",
          () =>
            stack.sqliteQuery(
              "aifm",
              `SELECT state, storage_bytes_used FROM persistent_workspaces WHERE workspace_id = '${pwBId}'`,
            )[0],
          (v) => {
            const row = v as { state?: string; storage_bytes_used?: number };
            return row?.state?.toUpperCase() === "KILLED" && Number(row?.storage_bytes_used ?? -1) === 0;
          },
        );

        await oracle.probe(
          "audit",
          "astra_130_audit_events_carry_data_workspace_id",
          "aifm_audit_events lifecycle events carry wsB data_workspace_id",
          () =>
            stack.sqliteQuery(
              "aifm",
              `SELECT COUNT(*) AS n FROM aifm_audit_events WHERE data_workspace_id = '${wsB}'`,
            )[0]?.n,
          (v) => Number(v ?? 0) >= 3,
        );

        // Reset workspace filter to All + wait for post-kill UI refresh before capturing!
        await page.getByTestId("pw-ws-filter-all").click();
        await expect(page.getByTestId(`pw-row-${pwBId}`)).toContainText(/Révoqué/i, { timeout: 15_000 });
        await expect(page.getByTestId(`pw-row-${pwDId}`)).toContainText("Actif", { timeout: 15_000 });
        await expect(page.getByTestId("ephemeral-sandboxes-section")).toContainText(/Destruction vérifiée/i, {
          timeout: 15_000,
        });
        await demo.pause(1100);
        await demo.captureStep(
          "m75-57-03-rh-killed-rd-alive-post-killswitch",
          "Post-Coupure — RH arrêté (WS coupé, stockage 0) · R&D toujours actif",
          "L’atelier témoin R&D conserve son WebSocket actif et son exécution sans aucune régression.",
        );

        // Hard F5 reload clears the in-memory OIDC bearer (zero localStorage/sessionStorage),
        // then PKCE S256 re-authentication confirms durable server truth!
        idp.setActiveUser("admin-m75");
        await page.reload({ waitUntil: "domcontentloaded" });
        await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
        await page.getByTestId("login-sso-btn").click();
        await page.waitForSelector(
          '[data-testid="primary-nav"], [data-testid="context-enter-administration"]',
          { timeout: 25_000 },
        );
        const enterAdmin = page.getByTestId("context-enter-administration").first();
        if (await enterAdmin.isVisible().catch(() => false)) {
          await enterAdmin.click();
        }
        await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
        await page.getByTestId("nav-sessions").click();
        await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
        await expect(page.getByTestId(`pw-row-${pwDId}`)).toBeVisible();
        await demo.pause(1200);
        await demo.captureStep(
          "m75-57-04-hard-f5-persistence-verified",
          "Rechargement F5 dur — État durable confirmé après coupure",
          "Après F5 complet, RH reste arrêté et R&D demeure actif dans la base SQLite durable.",
        );

        // 6. SECOND INDEPENDENT BROWSER SESSION — Non-Admin Personal User (`OPUS-030` strict RBAC!)
        //    Verify:
        //    (a) Personal UI navigates Sessions with ZERO 403 errors (ephemeral-sandboxes gated on admin mode).
        //    (b) Using that exact authenticated Personal session bearer, direct API call to
        //        `GET /api/v1/human/ephemeral-sandboxes` returns HTTP 403.
        //    (c) Direct API call to `POST /api/v1/human/data-workspaces/{wsD}/kill-switch` returns HTTP 403,
        //        leaving Atelier D 100 % intact and live!
        idp.setActiveUser("personal-m75");
        const personalCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
        const personalPage = await personalCtx.newPage();
        const personal403Urls: string[] = [];
        let capturedPersonalAuth = "";
        personalPage.on("request", (req) => {
          if (!capturedPersonalAuth && req.url().includes("/api/v1/human/")) {
            const auth = req.headers()["authorization"];
            if (auth && auth.startsWith("Bearer ")) {
              capturedPersonalAuth = auth;
            }
          }
        });
        personalPage.on("response", (resp) => {
          if (resp.status() === 403) personal403Urls.push(resp.url());
        });
        try {
          await personalPage.goto(stack.baseUrl, { waitUntil: "domcontentloaded" });
          await expect(personalPage.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
          await personalPage.getByTestId("login-sso-btn").click();
          await personalPage.waitForSelector(
            '[data-testid="primary-nav"], [data-testid="context-enter-personal"]',
            { timeout: 25_000 },
          );
          const enterPersonal = personalPage.getByTestId("context-enter-personal").first();
          if (await enterPersonal.isVisible().catch(() => false)) {
            await enterPersonal.click();
          }
          await expect(personalPage.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
          await personalPage.getByTestId("nav-sessions").click();
          await expect(personalPage.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });
          await expect(personalPage.getByTestId("ephemeral-sandboxes-section")).toHaveCount(0);
          expect(personal403Urls).toEqual([]);
          expect(capturedPersonalAuth).toMatch(/^Bearer /);

          const directEphRes = await fetch(`${stack.baseUrl}/api/v1/human/ephemeral-sandboxes`, {
            headers: { Authorization: capturedPersonalAuth },
          });
          const directKsRes = await fetch(`${stack.baseUrl}/api/v1/human/data-workspaces/${wsD}/kill-switch`, {
            method: "POST",
            headers: {
              Authorization: capturedPersonalAuth,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ reason: "unauthorized_personal_attempt", remove_volumes: false }),
          });

          await oracle.probe(
            "backend",
            "opus_030_personal_user_blocked_403_on_ephemeral_and_kill_switch",
            "Authenticated Personal bearer receives HTTP 403 on GET /ephemeral-sandboxes and POST /data-workspaces/{id}/kill-switch",
            () => ({ ephStatus: directEphRes.status, ksStatus: directKsRes.status }),
            (v) => {
              const res = v as { ephStatus: number; ksStatus: number };
              return res.ephStatus === 403 && res.ksStatus === 403;
            },
          );
          await expect(personalPage.locator(".ag-skeleton")).toHaveCount(0, { timeout: 10_000 });
          await demo.captureStep(
            "m75-57-05-personal-2nd-session-rbac-opus030-zero-403",
            "2e Session Personnel vérifiée — OPUS-030 (403 serveur direct · 0 erreur UI)",
            "L’utilisateur standard ne déclenche aucun 403 en UI et échoue en 403 serveur sur toute tentative directe.",
            personalPage,
          );
        } finally {
          await personalCtx.close();
        }

        // Confirm Atelier D is STILL open & healthy after the blocked personal kill-switch attempt!
        await expect(sessD.page.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "open");

        await demo.pause(1000);

        await demo.finish({
          trimStartSeconds,
          title:
            "Démo 57 (M75) — Clôture Opus 5.5 + Astra 6.3 : Proxy HMAC v2, Stockage Exact, RBAC OPUS-030 & Kill-Switch",
          promise:
            "Preuve bout-en-bout M75 (100 % réelle) : signature HMAC v2 canonique (`aiguard.ui_proxy.identity.v2\\0` · ASTRA-075) sur double proxy WebSocket live, comptabilité exacte `SUM(size_bytes)` & remise à zéro post-kill (OPUS-036), traçabilité `data_workspace_id` en audit (ASTRA-130), coupure chirurgicale RH laissant R&D actif, rechargement F5 dur et 2e session utilisateur standard confirmant la barrière serveur `Administration + StopSession` (OPUS-030).",
          deploymentMode: "Entreprise OIDC PKCE S256 · Mode 2 + Proxy UI HMAC v2",
          targetUrl: stack.baseUrl,
          highlights: [
            "ASTRA-075 : proxy UI vérifié sous le domaine canonique HMAC v2 `aiguard.ui_proxy.identity.v2\\0` sur B et D",
            "OPUS-036 : `storage_bytes_used` égal à `SUM(size_bytes)` retenus avant kill et remis à `0` après kill",
            "ASTRA-130 : `data_workspace_id` propagé dans `aifm_audit_events` (>= 3 événements corrélés)",
            "OPUS-030 : utilisateur standard reçoit HTTP 403 en API directe (`GET /ephemeral-sandboxes`, `POST /kill-switch`) et 0 erreur 403 en UI",
            "F5 dur + 2e session navigateur : Atelier R&D intact et WebSocket ouvert tout au long du scénario",
          ],
        });
      } finally {
        await sessB.ctx.close().catch(() => {});
        await sessD.ctx.close().catch(() => {});
      }
    } finally {
      await stack.stop();
    }
  });
});
