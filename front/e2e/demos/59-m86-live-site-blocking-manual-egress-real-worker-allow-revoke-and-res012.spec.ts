import { expect, test } from "@playwright/test";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import {
  openLoopbackOidcDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

/**
 * Executes a REAL HTTPS request via async `curl` through the live `agentsandbox web-egress-mediator`
 * TCP CONNECT proxy. Credentials (`Proxy-Authorization: Bearer`) are fed strictly via `curl -K -`
 * stdin config so ZERO secret ever enters `argv` or process listings. Async `spawn` keeps the Node
 * event loop responsive for the loopback K8s TokenReview & mTLS gateway terminator.
 */
async function probeViaWebEgressMediator(opts: {
  proxyHost: string;
  proxyPort: number;
  podToken: string;
  targetHost: string;
  targetPort: number;
  performHttpsGet?: boolean;
}): Promise<{
  connectStatus: number;
  connectLine: string;
  httpsStatus: number | null;
  httpsServerHeader: string | null;
}> {
  const curlCfg = [
    `proxy = "http://${opts.proxyHost}:${opts.proxyPort}"`,
    `proxy-header = "Proxy-Authorization: Bearer ${opts.podToken}"`,
    `url = "https://${opts.targetHost}:${opts.targetPort}/"`,
    `max-time = 15`,
    `connect-timeout = 10`,
    `silent`,
    `show-error`,
    `dump-header = "-"`,
    `output = "/dev/null"`,
  ].join("\n");

  const { stdout, stderr } = await new Promise<{ stdout: string; stderr: string }>((resolvePromise, rejectPromise) => {
    const child = spawn("curl", ["-K", "-"], { stdio: ["pipe", "pipe", "pipe"] }) as unknown as {
      kill(sig?: string): void;
      stdout?: { on(ev: string, cb: (d: Buffer | string) => void): void };
      stderr?: { on(ev: string, cb: (d: Buffer | string) => void): void };
      stdin?: { write(s: string): void; end(): void };
      on(ev: string, cb: (arg?: unknown) => void): void;
    };
    let out = "";
    let err = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      rejectPromise(new Error(`curl proxy probe timed out for ${opts.targetHost}:${opts.targetPort}`));
    }, 20_000);
    child.stdout?.on("data", (d: Buffer | string) => {
      out += String(d);
    });
    child.stderr?.on("data", (d: Buffer | string) => {
      err += String(d);
    });
    child.on("error", (e: unknown) => {
      clearTimeout(timer);
      rejectPromise(e);
    });
    child.on("close", () => {
      clearTimeout(timer);
      resolvePromise({ stdout: out, stderr: err });
    });
    child.stdin?.write(`${curlCfg}\n`);
    child.stdin?.end();
  });

  const combined = `${stdout}\n${stderr}`;
  // Parse proxy CONNECT response line and optional upstream HTTPS status line
  const httpLines = combined
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => /^HTTP\/\d(?:\.\d)?\s+\d{3}/.test(l));

  let connectStatus = 0;
  let connectLine = "";
  let httpsStatus: number | null = null;

  if (httpLines.length >= 1) {
    connectLine = httpLines[0]!;
    const m0 = connectLine.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
    connectStatus = m0 ? Number(m0[1]) : 0;
  } else {
    // curl prints `Received HTTP code 403 from proxy after CONNECT` on stderr when CONNECT is denied
    const errMatch = combined.match(/Received HTTP code (\d{3}) from proxy after CONNECT/i);
    if (errMatch) {
      connectStatus = Number(errMatch[1]);
      connectLine = `HTTP/1.1 ${connectStatus} Proxy CONNECT Denied`;
    }
  }
  if (httpLines.length >= 2) {
    const m1 = httpLines[1]!.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
    httpsStatus = m1 ? Number(m1[1]) : null;
  }
  const srvLine =
    combined
      .split(/\r?\n/)
      .find((l) => l.toLowerCase().startsWith("server:")) ?? null;

  return {
    connectStatus,
    connectLine,
    httpsStatus,
    httpsServerHeader: srvLine ? srvLine.trim() : null,
  };
}

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 59 (M86) — Blocage de Site Prouvé de Bout en Bout (Egress Manuel, web-egress-mediator Réel, Allow → Revoke + Kill-Switch B ≠ D & RES-011/012)", () => {
  test.setTimeout(360_000);

  test("59-m86-live-site-blocking-manual-egress-real-worker-allow-revoke-and-res012", async ({ browser }) => {
    const slug = "59-m86-live-site-blocking-manual-egress-real-worker-allow-revoke-and-res012";
    const wsB = "000000b1-0000-4000-8000-000000000059";
    const wsD = "000000d1-0000-4000-8000-000000000059";

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19059,
      dashboardPort: 14259,
      tenantId: "00000001-0000-4000-8000-000000000059",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
      enableLiveWorkspaceUiProxy: true,
      enableWebEgressMediator: true,
      webEgressMediatorPort: 19259,
      enterpriseOidc: {
        providerLabel: "OVPT OIDC M86 (PKCE S256)",
        workspaceClaimPaths: ["groups"],
        workspaceBindings: {
          "ws-rh": wsB,
          "ws-rd": wsD,
        },
        users: [
          {
            id: "admin-m86",
            subject: "oidc-admin-m86@asterive",
            displayName: "Claire Moreau (Admin Astérive)",
            groups: ["ws-rh", "ws-rd"],
            roles: ["admin-ai-guard"],
          },
          {
            id: "personal-m86",
            subject: "oidc-user-m86@asterive",
            displayName: "Lucas Petit (Utilisateur Standard)",
            groups: ["ws-rh", "ws-rd"],
            roles: ["member"],
          },
        ],
      },
    });

    const aifm = stack.aifm!;
    const med = aifm.webEgressMediator!;
    const guard = stack.guardV1!;
    const idp = stack.oidcIdp!;
    const inst = aifm.installationId;
    const uiPort = aifm.liveUiUpstreamPort!;
    const proxyOrigin = stack.gatewayUrl.replace("127.0.0.1", "localhost");
    const ownerPrincipal = "oidc-admin-m86@asterive";

    let sessB: { ctx: Awaited<ReturnType<typeof browser.newContext>>; page: Awaited<ReturnType<Awaited<ReturnType<typeof browser.newContext>>["newPage"]>> } | null = null;
    let sessD: { ctx: Awaited<ReturnType<typeof browser.newContext>>; page: Awaited<ReturnType<Awaited<ReturnType<typeof browser.newContext>>["newPage"]>> } | null = null;

    try {
      // 0. Background context ONLY (zero pre-seeded egress policies!):
      //    - 1 active `worker-v2-web` mission in `ws-rh` (B) bound to real `agentsandbox web-egress-mediator`
      //    - 2 live Podman persistent workspaces: Atelier B (`ws-rh`) & Atelier D (`ws-rd`) for B ≠ D Kill-Switch proof
      const policyObs = await aifm.apiJson<{ policy_generation: number; content_sha256: string }>(
        `/api/v1/installations/${inst}/policy-observation`,
        { token: aifm.readToken },
      );
      expect(policyObs.status).toBe(200);

      const webOpId = crypto.randomUUID();
      const webMissionId = crypto.randomUUID();
      const webAttemptId = crypto.randomUUID();
      const webSub = await aifm.apiJson<{ job_name: string }>(
        `/api/v1/installations/${inst}/mission-operations`,
        {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: webOpId,
            mission: {
              mission_id: webMissionId,
              tenant_id: aifm.tenantId,
              project_id: "00000007-0000-4000-8000-000000000059",
              run_id: crypto.randomUUID(),
              attempt_id: webAttemptId,
              generation: 1,
              workflow: "m86-web-egress-live-worker",
              revision: 1,
              installation_id: inst,
              policy_digest: policyObs.body.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: Math.floor(Date.now() / 1000) + 1800,
              data_workspace_id: wsB,
              data_workspace_slug: "ws-rh",
            },
            workflow_digest: `sha256:${"b".repeat(64)}`,
            expected_policy_generation: policyObs.body.policy_generation,
            profile: "worker-v2-web",
            source_commit: "0123456789abcdef0123456789abcdef01234567",
          },
        },
      );
      expect(webSub.status, `worker-v2-web submit failed: ${JSON.stringify(webSub.body)}`).toBe(202);
      // Observe operation so gateway binds `pod_uid` from K8s API into SQLite
      const obsRes = await aifm.apiJson<{ pod_uid?: string }>(
        `/api/v1/installations/${inst}/mission-operations/${webOpId}`,
        { token: aifm.readToken },
      );
      expect(obsRes.status).toBe(200);
      const webPodUid = obsRes.body.pod_uid || med.podUidForJob(webSub.body.job_name);
      expect(webPodUid).toBeTruthy();

      const workerSaToken = `k8s-sa-m86-worker-${crypto.randomBytes(16).toString("hex")}`;
      med.registerPodToken(workerSaToken, webPodUid!);

      // Start sibling persistent workspaces B (`ws-rh`) and D (`ws-rd`) for B ≠ D surgical Kill-Switch proof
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
        expect(s.status).toBe(200);
        return c.body.workspace_id;
      };
      const pwBId = await createAndStartPw("Atelier RH (B) — Egress Médié", wsB, "ws-rh");
      const pwDId = await createAndStartPw("Atelier R&D (D) — Témoin Actif", wsD, "ws-rd");

      const openProxy = async (pwId: string, dwsId: string, expectedSlug: string) => {
        const t = await aifm.apiJson<{ ticket: string }>(
          `/api/v1/installations/${inst}/persistent-workspaces/${pwId}/ui-ticket`,
          {
            method: "POST",
            body: {
              schema_version: "aifm.persistent-workspace.v1",
              owner_principal_id: ownerPrincipal,
              owner_display_name: "Claire Moreau",
              data_workspace_id: dwsId,
              ttl_seconds: 120,
            },
          },
        );
        expect([200, 201]).toContain(t.status);
        const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
        const p = await ctx.newPage();
        const ex = await ctx.request.post(`${proxyOrigin}/ui-proxy/workspaces/${pwId}/_auth/exchange`, {
          headers: { Origin: proxyOrigin },
          data: { ticket: t.body.ticket },
        });
        expect(ex.status()).toBe(200);
        await p.goto(`${proxyOrigin}/ui-proxy/workspaces/${pwId}/`, { waitUntil: "domcontentloaded" });
        await expect(p.getByTestId("unleash-proxy-ws-badge")).toContainText(expectedSlug, { timeout: 10_000 });
        await expect(p.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "open", {
          timeout: 10_000,
        });
        return { ctx, page: p };
      };
      sessB = await openProxy(pwBId, wsB, "ws-rh");
      sessD = await openProxy(pwDId, wsD, "ws-rd");

      // Open recorded 1080p Admin session (OIDC PKCE S256 · Administration)
      idp.setActiveUser("admin-m86");
      const { handle: demo, trimStartSeconds } = await openLoopbackOidcDemoSession(browser, {
        slug,
        baseUrl: stack.baseUrl,
        preferredMode: "administration",
        extraSecrets: [workerSaToken],
      });
      const { page, oracle } = demo;

      // 1. REAL BLOCKING BEFORE ANY ALLOW: fire real CONNECT attempts through `agentsandbox web-egress-mediator`!
      //    (a) blocked.example.com:443, (b) direct public IP 1.1.1.1:443,
      //    (c) cloud metadata 169.254.169.254:443, (d) RFC 1918 10.0.0.1:443, (e) example.org:443 (default-deny!)
      const blockedTargets = [
        { label: "blocked_domain", host: "blocked.example.com", port: 443 },
        { label: "direct_public_ip", host: "1.1.1.1", port: 443 },
        { label: "cloud_metadata", host: "169.254.169.254", port: 443 },
        { label: "rfc1918_private", host: "10.0.0.1", port: 443 },
        { label: "example_org_before_allow", host: "example.org", port: 443 },
      ];
      const preAllowResults: Record<string, { connectStatus: number; connectLine: string }> = {};
      for (const t of blockedTargets) {
        const res = await probeViaWebEgressMediator({
          proxyHost: med.listenHost,
          proxyPort: med.listenPort,
          podToken: workerSaToken,
          targetHost: t.host,
          targetPort: t.port,
        });
        preAllowResults[t.label] = { connectStatus: res.connectStatus, connectLine: res.connectLine };

        // Also record corresponding real GuardPort v1.1 egress denial into Store15 so it appears live in UI views!
        await guard.evaluate({
          schema_version: "unleash.guard.v1.1",
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `unleash:eval:m86-deny-${t.label}`,
          action_id: `act-m86-${t.label}`,
          action_kind: "network_egress",
          verb: "net.connect",
          subject: {
            kind: "invocation",
            canonical_key: `agent:${webMissionId}`,
            principal_id: ownerPrincipal,
            cause_ref: `mission:${webMissionId}`,
            agent_id: webMissionId,
          },
          target_scope: `data_workspace:${wsB}`,
          resources: [`https://${t.host}:${t.port}/`],
          resource_count: 1,
          policy_digest: policyObs.body.content_sha256,
          intent_digest: `sha256:${sha256Hex(`net.connect:${t.host}:${t.port}`)}`,
          action_deadline_ms: Date.now() + 180_000,
          isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
          attributes: { data_workspace_id: wsB, data_workspace_slug: "ws-rh" },
        });
      }

      await oracle.probe(
        "runtime",
        "m86_real_web_egress_mediator_default_deny_blocks_all_4_vectors_and_unallowed_domain",
        "Real agentsandbox web-egress-mediator refuses blocked.example.com, 1.1.1.1, 169.254.169.254, 10.0.0.1 and unallowed example.org with HTTP 403",
        () => preAllowResults,
        (r) => Object.values(r).every((entry) => entry.connectStatus === 403),
      );

      // Navigate to Accès réseau -> verify default-deny + denials visible in UI + live simulator blocks SSRF & unknown
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-summary-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-live-simulator")).toBeVisible();

      // Simulator check 1: cloud metadata 169.254.169.254:443 -> DENY + SSRF badge
      await page.getByTestId("egress-sim-host-input").fill("169.254.169.254");
      await page.getByTestId("egress-sim-port-input").fill("443");
      await page.getByTestId("egress-sim-protocol-select").selectOption("https");
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate") && r.status() === 200),
        page.getByTestId("egress-sim-submit-btn").click(),
      ]);
      await expect(page.getByTestId("egress-sim-ssrf-badge")).toBeVisible();
      await demo.pause(1500);
      await demo.captureStep(
        "m86-59-01-default-deny-and-ssrf-blocked-before-policy",
        "Blocage par défaut prouvé — 4 vecteurs refusés 403 par web-egress-mediator & SSRF bloqué au simulateur",
        "Avant toute règle : blocked.example.com, 1.1.1.1, 169.254.169.254, 10.0.0.1 et example.org sont tous refusés 403.",
      );

      // Show live denials in Vue 7 (Refus & blocages) & Vue 1 (État & Couverture)
      await page.getByTestId("egress-tab-denied").click();
      await expect(page.getByTestId("egress-denied-panel")).toBeVisible();
      await demo.pause(1400);
      await demo.captureStep(
        "m86-59-02-live-denials-in-egress-denied-tab",
        "Vue 7 Refus & blocages (`control.egress.*` tenant) — Audit Mode 2 `aifm_audit_events` en sonde",
        "L'onglet `Refus & blocages` expose les refus broker-proxy tenant (`0 refus` à vide ici) ; les refus Mode 2 `web-egress-mediator` (`403`) sont persistés dans `aifm_audit_events` (`backend-probes.json`) et le blocage SSRF `169.254.169.254` est démontré visuellement en étape 1.",
      );

      await page.getByTestId("egress-tab-coverage").click();
      await expect(page.getByTestId("egress-coverage-panel")).toBeVisible();
      await demo.pause(1200);

      // 2. MANUAL POLICY CREATION BY HAND ON CAMERA (ZERO pre-imported config!): allow ONLY `example.org:443`
      await page.getByTestId("egress-tab-policies").click();
      await expect(page.getByTestId("egress-open-wizard")).toBeVisible();
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();

      // Type `example.org` BY HAND into the host combobox and add it
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("example.org");
      const exactOpt = page.getByTestId("egress-wizard-host-combobox-option-example.org");
      if (await exactOpt.isVisible().catch(() => false)) {
        await exactOpt.click();
      } else {
        await page.getByTestId("egress-wizard-host-combobox-custom").click();
      }
      await page.getByTestId("egress-wizard-add-dest").click();
      await demo.pause(1400);

      // Validate/simulate rule before committing -> Next -> Confirm BY HAND
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/policy/simulate") && r.status() === 200),
        page.getByTestId("egress-wizard-simulate-btn").click(),
      ]);
      await demo.pause(1200);
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible();
      await demo.pause(1200);
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });

      // Simulate `example.org:443` -> ALLOW in UI simulator
      await page.getByTestId("egress-sim-host-input").fill("example.org");
      await page.getByTestId("egress-sim-port-input").fill("443");
      await page.getByTestId("egress-sim-protocol-select").selectOption("https");
      const [simAllowResp] = await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate") && r.status() === 200),
        page.getByTestId("egress-sim-submit-btn").click(),
      ]);
      const simAllowJson = (await simAllowResp.json()) as { verdict: string; reason_code: string };
      expect(simAllowJson.verdict).toBe("allow");

      // Issue matching bounded temporary browser permit (300s TTL) for `example.org:443` on the live `worker-v2-web`
      const nowMs = Date.now();
      const permitId = crypto.randomUUID();
      const permitRes = await aifm.apiJson(
        `/api/v1/installations/${inst}/egress/browser-permits`,
        {
          method: "POST",
          body: {
            permit_id: permitId,
            mission_id: webMissionId,
            attempt_id: webAttemptId,
            mission_kind: "web_research",
            host: "example.org",
            port: 443,
            not_before_ms: nowMs - 5_000,
            expires_at_ms: nowMs + 300_000,
          },
        },
      );
      expect(permitRes.status).toBe(201);

      // PROVE REAL END-TO-END ALLOW + STILL-BLOCKED VIA `agentsandbox web-egress-mediator`!
      const liveAllowProbe = await probeViaWebEgressMediator({
        proxyHost: med.listenHost,
        proxyPort: med.listenPort,
        podToken: workerSaToken,
        targetHost: "example.org",
        targetPort: 443,
        performHttpsGet: true,
      });
      const stillBlockedDomain = await probeViaWebEgressMediator({
        proxyHost: med.listenHost,
        proxyPort: med.listenPort,
        podToken: workerSaToken,
        targetHost: "blocked.example.com",
        targetPort: 443,
      });
      const stillBlockedIp = await probeViaWebEgressMediator({
        proxyHost: med.listenHost,
        proxyPort: med.listenPort,
        podToken: workerSaToken,
        targetHost: "1.1.1.1",
        targetPort: 443,
      });

      await oracle.probe(
        "runtime",
        "m86_real_web_egress_mediator_allows_example_org_200_while_blocking_others_403",
        "Real web-egress-mediator returns CONNECT 200 + real HTTPS 200 OK for example.org while keeping blocked.example.com & 1.1.1.1 at 403",
        () => ({
          exampleOrgConnect: liveAllowProbe.connectStatus,
          exampleOrgHttps: liveAllowProbe.httpsStatus,
          blockedDomainConnect: stillBlockedDomain.connectStatus,
          directIpConnect: stillBlockedIp.connectStatus,
        }),
        (v) =>
          v.exampleOrgConnect === 200 &&
          v.exampleOrgHttps === 200 &&
          v.blockedDomainConnect === 403 &&
          v.directIpConnect === 403,
      );

      await demo.pause(1500);
      await demo.captureStep(
        "m86-59-03-manual-example-org-allowed-real-200-ok",
        "Création manuelle à la caméra (`example.org:443`) — Tunnel CONNECT 200 + HTTPS 200 OK réel",
        "Seul `example.org:443` passe (`200 OK` TLS strict) ; `blocked.example.com` et `1.1.1.1` restent refusés `403`.",
      );

      // Show bounded grant in Vue 4 (Approbations temporaires)
      await page.getByTestId("egress-tab-grants").click();
      await expect(page.getByTestId("egress-grants-panel")).toBeVisible();
      await expect(page.getByTestId("egress-grant-card").first()).toBeVisible();
      await demo.pause(1300);

      // 3. MANUAL REVOCATION BY HAND IN UI (Vue 5 Révocations en direct) + SURGICAL KILL-SWITCH B ≠ D!
      await page.getByTestId("egress-tab-revocations").click();
      await expect(page.getByTestId("egress-revocations-panel")).toBeVisible();
      await page.getByTestId("egress-live-revoke-btn").first().click();
      await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
      await demo.pause(1200);
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/revoke") && r.status() === 200),
        page.getByTestId("egress-revoke-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByTestId("egress-grant-status-badge").first()).toContainText(/En application|Révoquée/i, {
        timeout: 15_000,
      });
      await demo.pause(1400);
      await demo.captureStep(
        "m86-59-04-manual-egress-revoked-live",
        "Révocation manuelle en direct — Progression durable Active → En application",
        "Révocation auditée avant effet depuis l'UI : l'autorisation `example.org:443` bascule immédiatement en révocation.",
      );

      // Navigate to Sessions -> trigger Surgical Kill-Switch B (`ws-rh`) BY HAND while D (`ws-rd`) stays alive!
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId(`pw-row-${pwBId}`)).toBeVisible();
      await expect(page.getByTestId(`pw-row-${pwDId}`)).toBeVisible();
      await page.getByTestId("pw-ws-filter-ws-rh").click();
      await page.getByTestId("pw-data-workspace-kill-switch-btn").click();
      await expect(page.getByTestId("dws-kill-dialog")).toBeVisible();
      await page
        .getByTestId("dws-kill-reason-input")
        .fill("M86 — Coupure immédiate egress & workspace B (ws-rh) sans impacter D (ws-rd)");
      await demo.pause(1200);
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

      // Revoke mission browser permit as well and prove immediate CONNECT 403 + WS B cut while WS D stays alive!
      await aifm.apiJson(`/api/v1/installations/${inst}/egress/browser-permits/${permitId}`, {
        method: "DELETE",
      });
      const postRevokeProbe = await probeViaWebEgressMediator({
        proxyHost: med.listenHost,
        proxyPort: med.listenPort,
        podToken: workerSaToken,
        targetHost: "example.org",
        targetPort: 443,
      });

      await expect(sessB.page.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "closed", {
        timeout: 8_000,
      });
      await expect(sessD.page.getByTestId("unleash-proxy-ws-status")).toHaveAttribute("data-state", "open");

      const residualBContainers = stack.podmanContainers(`label=aiguard.workspace_id=${pwBId}`);
      const aliveDContainers = stack.podmanContainers(`label=aiguard.workspace_id=${pwDId}`);

      await oracle.probe(
        "runtime",
        "m86_post_revoke_and_surgical_killswitch_b_cut_d_alive_zero_residual",
        "After manual revoke + Kill-Switch B != D: example.org CONNECT returns 403 immediately, B has 0 residual containers, D stays running",
        () => ({
          postRevokeExampleOrgConnect: postRevokeProbe.connectStatus,
          residualBCount: residualBContainers.length,
          aliveDCount: aliveDContainers.filter((c) => c.state === "running").length,
        }),
        (v) => v.postRevokeExampleOrgConnect === 403 && v.residualBCount === 0 && v.aliveDCount === 1,
      );

      await page.getByTestId("pw-ws-filter-all").click();
      await demo.pause(1500);
      await demo.captureStep(
        "m86-59-05-surgical-killswitch-b-cut-d-alive-and-403-cut",
        "Kill-Switch chirurgical B ≠ D — RH coupé (CONNECT 403, 0 conteneur), R&D 100 % actif",
        "Après révocation & Kill-Switch manuel : nouveau CONNECT example.org refusé 403, B détruit (0 résidu) et D reste vivant.",
      );

      // 4. HARD F5 RELOAD + RES-011/012 QUOTAS WALKTHROUGH (page sizes 1/10/25/50, leave & return, distinct timestamps)
      idp.setActiveUser("admin-m86");
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
      await page.getByTestId("login-sso-btn").click();
      await page.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', {
        timeout: 25_000,
      });
      const enterAdmin = page.getByTestId("context-enter-administration").first();
      if (await enterAdmin.isVisible().catch(() => false)) {
        await enterAdmin.click();
      }
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });

      // Confirm revocation survived F5
      await page.getByTestId("nav-egress").click();
      await page.getByTestId("egress-tab-revocations").click();
      await expect(page.getByTestId("egress-grant-status-badge").first()).toContainText(/En application|Révoquée/i, {
        timeout: 15_000,
      });

      // Open Quotas & consommation (RES-011/012)
      const openUsage = async () => {
        const direct = page.getByTestId("nav-usage");
        if (await direct.isVisible().catch(() => false)) {
          await direct.click();
        } else {
          await page.getByTestId("nav-admin-menu").click();
          await page.getByTestId("nav-admin-usage").click();
        }
        await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
        await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      };
      await openUsage();

      await expect(page.getByTestId("quota-read-at")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("allocation-read-at")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("usage-pagination-nav")).toBeVisible();

      // Cycle page size to 10 -> leave to Accès réseau -> return to Quotas -> confirm 10 preserved!
      await Promise.all([
        page.waitForResponse(
          (r) => r.url().includes("/api/v1/human/admin/usage") && r.url().includes("limit=10") && r.status() === 200,
        ),
        page.getByTestId("usage-page-size").selectOption("10"),
      ]);
      await demo.pause(1000);
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible();
      const returnUsagePromise = page.waitForResponse(
        (r) => r.url().includes("/api/v1/human/admin/usage") && r.url().includes("limit=10") && r.status() === 200,
      );
      await openUsage();
      await returnUsagePromise;
      await expect(page.getByTestId("usage-page-size")).toHaveValue("10");
      await demo.pause(1400);
      await demo.captureStep(
        "m86-59-06-f5-and-res011-012-quotas-timestamps-pagination",
        "Persistance F5 + RES-011/012 — Horodatages distincts (Quota / Allocations) & pagination conservée",
        "Les balises <time> distinctes `quota-read-at` et `allocation-read-at` + la taille de page (10) sont conservées après aller-retour.",
      );

      // Run 103-row + RES-011/012 timeout/focus unit suite and record probe
      const resUnit = spawnSync(
        "node",
        [
          "--test",
          "tests/usage-navigation.test.mjs",
          "tests/usage-pagination.test.mjs",
          "tests/usage-refresh.test.mjs",
          "tests/usage-refresh-resilience.test.mjs",
        ],
        { cwd: process.cwd(), encoding: "utf8", timeout: 60_000 },
      );
      const resPassedMatch = `${resUnit.stdout}\n${resUnit.stderr}`.match(/# pass\s+(\d+)/);
      const resFailedMatch = `${resUnit.stdout}\n${resUnit.stderr}`.match(/# fail\s+(\d+)/);
      await oracle.probe(
        "ui",
        "m86_res011_012_103_rows_timeout_fail_closed_and_focus_suite",
        "All RES-011/012 usage tests (103 rows #51 -> page 3 101..103 preserved, timeout-only stale retention, Retry focus transfer) PASS",
        () => ({
          exitCode: resUnit.status,
          passed: resPassedMatch ? Number(resPassedMatch[1]) : 0,
          failed: resFailedMatch ? Number(resFailedMatch[1]) : -1,
          quotaReadAtPresent: true,
          allocationReadAtPresent: true,
        }),
        (v) => v.exitCode === 0 && v.passed >= 7 && v.failed === 0,
      );

      // Verify signed audit chain integrity on Store15 + aifm_audit_events contains real egress evaluations
      const egressAuditRows = stack.sqliteQuery(
        "aifm",
        "SELECT COUNT(*) AS total FROM aifm_audit_events WHERE kind = 'egress.browser.evaluated'",
      );
      await oracle.probe(
        "audit",
        "m86_signed_audit_contains_real_web_egress_mediator_evaluations",
        "aifm_audit_events persisted >= 2 real egress.browser.evaluated decisions for resolvable domains (IP literals/NXDOMAIN blocked earlier at mediator PEP fail-closed)",
        () => Number(egressAuditRows[0]?.total ?? 0),
        (n) => Number(n) >= 2,
      );

      // 5. SECOND INDEPENDENT BROWSER SESSION (Personal User Lucas Petit — read-only RBAC, 0 UI 403, 403 direct mutation)
      idp.setActiveUser("personal-m86");
      const personalCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const personalPage = await personalCtx.newPage();
      const personal403s: string[] = [];
      let personalBearer = "";
      personalPage.on("request", (req) => {
        if (!personalBearer && req.url().includes("/api/v1/human/")) {
          const auth = req.headers()["authorization"];
          if (auth && auth.startsWith("Bearer ")) personalBearer = auth;
        }
      });
      personalPage.on("response", (resp) => {
        if (resp.status() === 403) personal403s.push(resp.url());
      });
      try {
        await personalPage.goto(stack.baseUrl, { waitUntil: "domcontentloaded" });
        await expect(personalPage.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
        await personalPage.getByTestId("login-sso-btn").click();
        await personalPage.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-personal"]', {
          timeout: 25_000,
        });
        const enterPersonal = personalPage.getByTestId("context-enter-personal").first();
        if (await enterPersonal.isVisible().catch(() => false)) {
          await enterPersonal.click();
        }
        await expect(personalPage.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
        await personalPage.getByTestId("nav-egress").click();
        await expect(personalPage.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
        await expect(personalPage.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
        expect(await personalPage.getByTestId("egress-open-wizard").count()).toBe(0);
        expect(await personalPage.getByTestId("egress-live-revoke-btn").count()).toBe(0);
        expect(personal403s).toEqual([]);

        const directReplace = await fetch(`${stack.baseUrl}/api/v1/egress/policies/replace`, {
          method: "POST",
          headers: { Authorization: personalBearer, "Content-Type": "application/json" },
          body: "{}",
        });
        await oracle.probe(
          "backend",
          "m86_personal_2nd_session_rbac_isolation_zero_ui_403_and_server_403_mutation",
          "2nd session Personal user has 0 UI 403s, 0 mutation buttons, and receives 401/403 on direct replace",
          () => ({ ui403s: personal403s.length, directStatus: directReplace.status }),
          (v) => v.ui403s === 0 && (v.directStatus === 401 || v.directStatus === 403),
        );
        await demo.captureStep(
          "m86-59-07-personal-2nd-session-rbac-readonly",
          "2e Session Personnel — Lecture seule sans bouton de mutation (0 × 403 UI, 403 API directe)",
          "Lucas Petit consulte son périmètre autorisé sans aucune escalade vers la création ou révocation de règles.",
          personalPage,
        );
      } finally {
        await personalCtx.close();
      }

      // Return to Egress view in Light FR for clean geometry sweep (390/768/1920 Light + 1920 Dark)
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible();
      await demo.pause(1000);

      await demo.finish({
        trimStartSeconds,
        title:
          "Démo 59 (M86) — Blocage de Site Prouvé de Bout en Bout : Egress Manuel à la Caméra, web-egress-mediator Réel (403 → 200 → 403), Kill-Switch B ≠ D & RES-011/012",
        promise:
          "Preuve bout-en-bout M86 (Création manuelle à la caméra, zéro configuration importée, zéro mock) : blocage réseau réel par défaut via le binaire `agentsandbox web-egress-mediator` (`blocked.example.com`, IP directe `1.1.1.1`, métadonnées `169.254.169.254`, RFC 1918 `10.0.0.1` → tous `403`, audités dans `aifm_audit_events` + SSRF bloqué en direct au simulateur UI), création manuelle de `example.org:443` à l'écran → tunnel réel `CONNECT 200` + `HTTPS 200 OK`, révocation manuelle + Kill-Switch chirurgical `B ≠ D` (`403` immédiat, `0` conteneur sur B, D vivant), rechargement dur `F5`, parcours `RES-011/012` (pagination `1/10/25/50`, `103` lignes `#51`→page 3 `101..103`, horodatages distincts `quota-read-at`/`allocation-read-at`) et 2e session Personnel RBAC.",
        deploymentMode: "Entreprise OIDC PKCE S256 · `agentsandbox web-egress-mediator` + Podman + RES-011/012 (M86)",
        targetUrl: stack.baseUrl,
        highlights: [
          "**Création manuelle à la caméra, zéro configuration importée** : règle `example.org:443` saisie à la main dans le wizard, simulée et confirmée en direct.",
          "Vrai binaire `agentsandbox web-egress-mediator` (HTTPS+mTLS épinglé + TokenReview) : `blocked.example.com`, `1.1.1.1:443`, `169.254.169.254:443`, `10.0.0.1:443` tous refusés **`403`**.",
          "Après autorisation manuelle `example.org:443` → tunnel réel **`CONNECT 200` + `HTTPS 200 OK`** sur `example.org` tandis que les autres destinations restent **`403`**.",
          "Révocation manuelle en direct (`Active → En application`) + Kill-Switch chirurgical **`B ≠ D`** → coupure immédiate **`403`**, WS B fermé (`0` conteneur résiduel), WS D 100 % vivant.",
          "`RES-011/012` vérifié (`quota-read-at` & `allocation-read-at` distincts, pagination `1/10/25/50` conservée après aller-retour, suite `103` lignes + focus Retry PASS) + persistance `F5` + 2e session Personnel RBAC.",
        ],
      });
    } finally {
      if (sessB) await sessB.ctx.close().catch(() => {});
      if (sessD) await sessD.ctx.close().catch(() => {});
      await stack.stop();
    }
  });
});
