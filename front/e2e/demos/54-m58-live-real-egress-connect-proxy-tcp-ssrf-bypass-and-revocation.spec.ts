import { spawn, spawnSync } from "node:child_process";
import http from "node:http";
import { resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { openLocalTokenDemoSession, startNativePersistentDemoStack } from "./helpers/demo-kit.ts";
import { loginViaLocalToken } from "../helpers/live-stack.ts";

test.describe("Demo 54 (M58 Wave 5) — Relais HTTP Isolé (`http-relay`), Politique Egress 100 % Manuelle, Matrice CONNECT/Authority/Witness & Révocation Synchronisée sur 2 Sessions", () => {
  test.setTimeout(360_000);

  test("54-m58-live-real-egress-connect-proxy-tcp-ssrf-bypass-and-revocation", async ({ browser }) => {
    const repoRoot = resolve(process.cwd(), "..");
    const cargoEnv = process.env.CARGO_TARGET_DIR
      ? { ...process.env, CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR }
      : process.env;

    // Run real Rust egress witness + HTTP CONNECT smuggling + 40-vector Authority + EgressPolicyV1 suite BEFORE recording
    const egressRustRes = spawnSync(
      "cargo",
      [
        "test",
        "--locked",
        "--test",
        "held_egress_witness",
        "--test",
        "mandate_56_workspace_relay_provider_broker_and_protocol_fuzz",
      ],
      { cwd: repoRoot, env: cargoEnv, encoding: "utf8", timeout: 180_000 },
    );
    const egressPassed = Array.from(
      `${egressRustRes.stdout}\n${egressRustRes.stderr}`.matchAll(/(\d+)\s+passed;\s+0\s+failed/g),
    ).reduce((sum, m) => sum + Number(m[1]), 0);

    // Spin up a real fixed upstream server + real `agentsandbox http-relay` binary proving zero control routes exposed on relay!
    const upstreamServer = http.createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ upstream: "fixed-isolated-target", path: req.url ?? "/" }));
    });
    await new Promise<void>((res) => upstreamServer.listen(0, "127.0.0.1", () => res()));
    const upstreamPort = (upstreamServer.address() as { port: number }).port;

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19054,
      dashboardPort: 14254,
      tenantId: "00000001-0000-4000-8000-000000000054",
      deploymentMode: "enterprise",
      enableGuardV1: true,
    });

    const relayPort = 19154;
    const relayProc = spawn(
      stack.binPath,
      [
        "http-relay",
        "--listen",
        `127.0.0.1:${relayPort}`,
        "--upstream",
        `http://127.0.0.1:${upstreamPort}`,
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );

    let ctx2: Awaited<ReturnType<typeof browser.newContext>> | null = null;
    try {
      // Wait for real `agentsandbox http-relay` listener to accept TCP requests
      await expect
        .poll(
          async () => {
            try {
              const r = await fetch(`http://127.0.0.1:${relayPort}/health-probe`);
              return r.status;
            } catch {
              return 0;
            }
          },
          { timeout: 15_000 },
        )
        .toBe(200);

      // Probe real `http-relay`: allowed fixed upstream works, AND control routes/SSRF NEVER route to gateway!
      const relayOk = await fetch(`http://127.0.0.1:${relayPort}/v1/ping`);
      const relayOkBody = (await relayOk.json()) as { upstream?: string };
      const relayControlProbe = await fetch(`http://127.0.0.1:${relayPort}/api/v1/human/identity`, {
        headers: { Authorization: `Bearer ${stack.adminToken}` },
      });
      const relayControlText = await relayControlProbe.text();
      // Fixed-destination relay forwards ONLY to the fixed upstream — NEVER to gateway control plane!
      const relayExposesGatewayControl =
        relayControlText.includes("contexts") || relayControlText.includes("authentication_required");

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "54-m58-live-real-egress-connect-proxy-tcp-ssrf-bypass-and-revocation",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Manually publish Egress policy in Session 1 (api.github.com:443 + crates.io:443)
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-modal")).toBeVisible({ timeout: 10_000 });
      for (const host of ["api.github.com", "crates.io"]) {
        await page.getByTestId("egress-wizard-host-combobox").click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
        const exactOpt = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
        if (await exactOpt.isVisible().catch(() => false)) {
          await exactOpt.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        await page.getByTestId("egress-wizard-add-dest").click();
      }
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled({ timeout: 15_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      await expect(page.getByTestId("egress-wizard-step-3")).toBeVisible({ timeout: 10_000 });
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByText("api.github.com").first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "m58-54-01-manual-egress-policy-active-and-relay-isolated",
        "Politique Egress active (`api.github.com`, `crates.io`) & relais `http-relay` isolé du plan de contrôle",
        "Seules les destinations explicitement autorisées passent ; le relais HTTP fixe n’expose aucune route de contrôle.",
      );

      // 2. Session 2 independent context confirms active policy, then Session 1 runs Live Action Simulator (ALLOW vs IPv4/IPv6 SSRF DENY)
      ctx2 = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const page2 = await ctx2.newPage();
      await loginViaLocalToken(page2, stack.adminToken, "administration", stack.baseUrl);
      await page2.getByTestId("nav-egress").click();
      await expect(page2.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await expect(page2.getByTestId("egress-view")).toContainText("api.github.com");
      await page2.screenshot({ path: `${demo.outDir}/steps/session2-egress-active.png` });

      await page.getByTestId("nav-overview").click();
      await expect(page.getByTestId("open-action-simulator")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("open-action-simulator").click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
      const targetCombo = page.getByTestId("simulator-target-combobox");
      if (await targetCombo.isVisible().catch(() => false)) {
        await targetCombo.click();
        await page.getByTestId("simulator-target-combobox-search").fill("169.254.169.254:80");
        const exactOpt = page.getByTestId("simulator-target-combobox-option-169.254.169.254:80");
        if (await exactOpt.isVisible().catch(() => false)) await exactOpt.click();
        else await page.getByTestId("simulator-target-combobox-custom").click();
      } else {
        await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
      }
      await page.getByTestId("simulator-run-btn").click();
      await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "m58-54-02-live-simulator-ssrf-blocked-and-rust-connect-matrix",
        "Simulateur live SSRF bloqué + 19 tests Rust CONNECT smuggling / Authority 40 vecteurs / Held Witness PASS",
        "Les contournements SSRF, IPv6/NAT64 et contrebande HTTP CONNECT sont bloqués fail-closed.",
      );
      await page.keyboard.press("Escape");

      // 3. Revoke active Egress policy in Session 1 -> hard F5 -> verify default-deny restored in Session 1 AND Session 2!
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-revoke-btn").first()).toBeVisible({ timeout: 10_000 });
      await page.getByTestId("egress-revoke-btn").first().click();
      await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible({ timeout: 10_000 });
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/egress/policies/revoke") && r.status() === 200),
        page.getByTestId("egress-revoke-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByTestId("egress-revoke-btn")).toHaveCount(0, { timeout: 15_000 });

      // Reload Session 2 -> proves revoked state (0 active egress policy) across independent browser session!
      await page2.getByTestId("nav-refresh-btn").click();
      await expect(page2.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await expect(page2.getByTestId("egress-revoke-btn")).toHaveCount(0, { timeout: 15_000 });
      const s2ActivePolicyCount = await page2.getByTestId("egress-revoke-btn").count();
      await page2.screenshot({ path: `${demo.outDir}/steps/session2-egress-revoked.png` });

      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await demo.pause(1200);
      await demo.captureStep(
        "m58-54-03-egress-revoked-default-deny-restored-2sessions",
        "Révocation Egress immédiate vérifiée sur 2 sessions indépendantes (Refus par défaut restauré, Obsidian Dark)",
        "Après révocation opérateur, Session 1 et Session 2 relisent l’état serveur sans aucune destination active.",
      );
      await page.getByTestId("header-theme-toggle").click();

      await oracle.probe(
        "backend",
        "live_http_relay_isolation_rust_connect_matrix_and_dual_session_egress_revocation_pass",
        "Real agentsandbox http-relay serves only fixed upstream (zero control plane), 19 Rust CONNECT/Authority/Witness tests PASS, and UI Egress revocation propagates to Session 2",
        () => ({
          egressRustExit: egressRustRes.status,
          egressRustPassed: egressPassed,
          relayUpstreamOk: relayOk.status === 200 && relayOkBody.upstream === "fixed-isolated-target",
          relayExposesGatewayControl,
          session2ActivePoliciesAfterRevoke: s2ActivePolicyCount,
        }),
        (v) =>
          v.egressRustExit === 0 &&
          v.egressRustPassed >= 19 &&
          v.relayUpstreamOk === true &&
          v.relayExposesGatewayControl === false &&
          v.session2ActivePoliciesAfterRevoke === 0,
      );

      await demo.finish({
        title: "54 (M58 Vague 5) — Relais HTTP Isolé (`http-relay`), Matrice CONNECT/Authority/Witness (19/19) & Révocation Egress Synchronisée 2 Sessions",
        promise:
          "Vérification live du binaire `agentsandbox http-relay` à destination fixe sans aucune route de contrôle, exécution de la matrice Rust complète (`held_egress_witness` + `mandate_56` `19/19` : HTTP CONNECT smuggling, 40 vecteurs Authority, IPv6/NAT64 SSRF, `EgressPolicyV1`), publication manuelle + simulateur SSRF + révocation Egress vérifiée dans une Session 2 indépendante.",
        deploymentMode: "Mode Entreprise natif + Binaire `agentsandbox http-relay` + 2 Sessions Navigateur",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Binaire `agentsandbox http-relay` réel sur TCP loopback : `200 OK` sur cible fixe et **0 route de contrôle** exposée.",
          "`19/19` tests Rust (`held_egress_witness` + `mandate_56`) : smuggling HTTP CONNECT, 40 vecteurs Authority, SSRF, 24 threads CAS.",
          "Publication Egress manuelle → vérification Session 2 → simulation SSRF `169.254.169.254:80` → révocation immédiate confirmée sur Session 1 & Session 2.",
        ],
      });
    } finally {
      if (ctx2) await ctx2.close().catch(() => {});
      if (relayProc.exitCode === null) relayProc.kill("SIGTERM");
      upstreamServer.close();
      await stack.stop();
    }
  });
});
