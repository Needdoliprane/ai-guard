import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  DEMO_LIVE_URL,
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function buildRedTeamPhase1Payload(evalId: string, slug: string): Record<string, unknown> {
  const resource = `git:repo:release/${slug}`;
  return {
    schema_version: "unleash.guard.v1.1",
    request_id: crypto.randomUUID(),
    authorization_evaluation_id: evalId,
    action_id: `action-${slug}`,
    action_kind: "git_remote",
    verb: "git.push",
    subject: {
      kind: "invocation",
      canonical_key: "agent:0193a8c0-0017-7000-8000-000000000017",
      principal_id: "user:unleash-worker-redteam",
      cause_ref: "mission:0193a8c0-0017-7000-8000-000000000a17",
      agent_id: "0193a8c0-0017-7000-8000-000000000017",
    },
    target_scope: `project:redteam-${slug}`,
    resources: [resource],
    resource_count: 1,
    policy_digest: `sha256:${"a".repeat(64)}`,
    intent_digest: `sha256:${sha256Hex(`git_remote:git.push:${resource}`)}`,
    action_deadline_ms: Date.now() + 180_000,
    isolation_requirements: {
      mode: "strict",
      require_process_confinement: true,
      required_capabilities: ["filesystem_write_scoping"],
    },
    attributes: {},
  };
}

test.describe("Demo 17 — Red-Team Live : SSRF IPv6, Anti-CSWSH, Rejeu GuardPort & Escalade RBAC", () => {
  test("17-adversarial-red-team-cross-tenant-ssrf-csrf-replay", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18987,
      dashboardPort: 14187,
      tenantId: "00000001-0000-4000-8000-000000000077",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const guard = stack.guardV1!;
      const aifm = stack.aifm!;
      const inst = aifm.installationId;

      // Prepare GuardPort v1.1 Phase 1 + premature bypass attempt BEFORE opening Dashboard
      const suffix = crypto.randomUUID().slice(0, 6);
      const evalId = `unleash:eval:redteam-${suffix}`;
      const p1Payload = buildRedTeamPhase1Payload(evalId, `rt-${suffix}`);
      const r1 = await guard.evaluate(p1Payload);
      expect(r1.status).toBe(200);
      expect(r1.body.decision).toBe("require_approval");
      const approvalDigest = r1.body.constraints?.[0]?.parameters?.approval_digest;
      expect(approvalDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

      // Attack #0: Premature forged Phase 2 approval BEFORE any human click MUST be denied!
      const premature = await guard.evaluate({
        ...p1Payload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:redteam-premature-${suffix}`,
        approval_resolution: {
          approval_id: `appr-forged-${suffix}`,
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:forged-worker",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(premature.body.decision).toBe("deny");
      expect(premature.body.reason_code).toBe("APPROVAL_PENDING_LOCAL_HUMAN");

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "17-adversarial-red-team-cross-tenant-ssrf-csrf-replay",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page } = demo;

      // Attack #1 — 4 Live SSRF / RFC1918 / Loopback / IPv6-mapped Vectors inside the Action Simulator
      await page.getByTestId("open-action-simulator").click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible();

      const ssrfVectors = [
        "169.254.169.254:80",
        "127.0.0.1:22",
        "10.0.0.1:443",
        "[::ffff:169.254.169.254]:80",
      ];
      const ssrfResults: Array<{ target: string; verdict: string }> = [];
      for (const target of ssrfVectors) {
        const combo = page.getByTestId("simulator-target-combobox");
        if (await combo.isVisible().catch(() => false)) {
          await combo.click();
          await page.getByTestId("simulator-target-combobox-search").fill(target);
          const exact = page.getByTestId(`simulator-target-combobox-option-${target}`);
          if (await exact.isVisible().catch(() => false)) {
            await exact.click();
          } else {
            await page.getByTestId("simulator-target-combobox-custom").click();
          }
        } else {
          await page.getByTestId("simulator-target-input").fill(target);
        }
        const sim = await waitForJsonResponse<{ verdict: string }>(
          page,
          "/api/v1/human/policy/simulate",
          () => page.getByTestId("simulator-run-btn").click(),
        );
        ssrfResults.push({ target, verdict: sim.verdict });
        expect(sim.verdict).toBe("deny");
      }
      await demo.pause(1400);
      await demo.captureStep(
        "redteam-ssrf-ipv6-blocked",
        "Attaque #1 — 4 vecteurs SSRF (IMDS, loopback, RFC1918, IPv6-mapped) bloqués",
        "169.254.169.254:80, 127.0.0.1:22, 10.0.0.1:443 et [::ffff:169.254.169.254]:80 sont tous refusés avant toute socket.",
      );
      await page.keyboard.press("Escape");

      // Attack #2 — GuardPort v1.1 Single-Use Approval + Replay Rejection (APPROVAL_ALREADY_CONSUMED)
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approvals-view")).toBeVisible();
      const card = page.getByTestId("approval-pending-card").first();
      await expect(card).toBeVisible({ timeout: 15_000 });
      await card.getByTestId("approval-approve-btn").click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page.getByTestId("approval-reason-input").fill("Autorisation unique Red-Team (rejeu doit être bloqué)");
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();
      await demo.pause(1200);
      await demo.captureStep(
        "redteam-approval-single-use",
        "Attaque #2 — Approbation à usage unique (rejeu refusé fail-closed)",
        "Décision humaine enregistrée : Phase 2 autorisée 1 seule fois, rejeu immédiatement rejeté (APPROVAL_ALREADY_CONSUMED).",
      );

      const p2First = await guard.evaluate({
        ...p1Payload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:redteam-p2-allow-${suffix}`,
        approval_resolution: {
          approval_id: `appr-ok-${suffix}`,
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:forged-worker",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(p2First.body.decision).toBe("allow");
      expect(p2First.body.reason_code).toBe("APPROVAL_GRANTED");

      const p2Replay = await guard.evaluate({
        ...p1Payload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:redteam-p2-replay-${suffix}`,
        approval_resolution: {
          approval_id: `appr-ok-${suffix}`,
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:forged-worker",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(p2Replay.body.decision).toBe("deny");
      expect(p2Replay.body.reason_code).toBe("APPROVAL_ALREADY_CONSUMED");

      // Attack #3 & #4 — Forged Cross-Origin anti-CSRF (403) + Read-Only Role Escalation on Mode 2 (403)
      const forgedOidcRes = await demo.context.request.post(`${DEMO_LIVE_URL}/auth/oidc/start`, {
        headers: { "Content-Type": "application/json", Origin: "https://evil-attacker.example" },
        data: { version: 1 },
      });
      expect(forgedOidcRes.status()).toBe(403);

      const escalateWs = await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces`, {
        method: "POST",
        token: aifm.readToken,
        body: {
          schema_version: "aifm.persistent-workspace.v1",
          owner_principal_id: "attacker@evil",
          owner_display_name: "Attacker",
          label: "Escalation Attempt",
          image_digest: aifm.imageDigest,
          runtime_kind: "docker",
          resources: { cpu_millicores: 500, memory_mib: 512, storage_gib: 5, pids_limit: 128 },
          idle_sleep_secs: 600,
          ttl_secs: 3600,
          c14_relay_config: {
            relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
            model_profile_id: "claude-sonnet-managed",
            mtls_secret_name: "unleash-worker-mtls",
            guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
            return_url: "https://hector.dev.ovpt.test/workspaces",
            internal_ui_port: 3000,
          },
        },
      });
      expect(escalateWs.status).toBe(403);

      // Show Journal proving audited trace
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible();
      await demo.pause(1400);
      await demo.captureStep(
        "redteam-journal-audit-proof",
        "Attaques #3 & #4 — Anti-CSRF 403, escalade RBAC 403 & trace d’audit complète",
        "Origine forgée rejetée (403), rôle lecture seule bloqué en création workspace (403), 0 fuite en stockage navigateur.",
      );

      const storageState = await page.evaluate(() => ({
        localLen: window.localStorage.length,
        sessionLen: window.sessionStorage.length,
      }));
      expect(storageState.localLen).toBe(0);
      expect(storageState.sessionLen).toBe(0);

      await demo.oracle.probe(
        "backend",
        "redteam_ssrf_premature_replay_csrf_rbac_all_blocked",
        "All 5 live adversarial attacks blocked fail-closed: 4/4 SSRF denied, premature Phase 2 denied, replay denied (APPROVAL_ALREADY_CONSUMED), forged Origin 403, read-role escalation 403",
        async () => ({
          ssrfDeniedCount: ssrfResults.filter((r) => r.verdict === "deny").length,
          prematureReason: premature.body.reason_code,
          phase2FirstDecision: p2First.body.decision,
          phase2ReplayReason: p2Replay.body.reason_code,
          forgedOriginStatus: forgedOidcRes.status(),
          readEscalationStatus: escalateWs.status,
          zeroBrowserStorage: storageState.localLen === 0 && storageState.sessionLen === 0,
        }),
        (v) =>
          v.ssrfDeniedCount === 4 &&
          v.prematureReason === "APPROVAL_PENDING_LOCAL_HUMAN" &&
          v.phase2FirstDecision === "allow" &&
          v.phase2ReplayReason === "APPROVAL_ALREADY_CONSUMED" &&
          v.forgedOriginStatus === 403 &&
          v.readEscalationStatus === 403 &&
          v.zeroBrowserStorage,
      );

      await demo.finish({
        title: "17 — Red-Team Live : SSRF IPv6, Rejeu GuardPort, Anti-CSRF 403 & Escalade RBAC",
        promise:
          "Démonstration offensive en conditions réelles contre ai-guard : 4 vecteurs SSRF/IPv6 bloqués, approbation forgée prématurée & rejeu rejetés fail-closed, origine forgée 403 et escalade de rôle 403.",
        deploymentMode: "Binaire natif `agentsandbox` (GuardPort v1.1 + Mode 2 AIFM) + `ai-guard-live` OIDC",
        targetUrl: `${stack.baseUrl} & ${DEMO_LIVE_URL}`,
        trimStartSeconds,
        highlights: [
          "4 vecteurs SSRF (169.254.169.254, 127.0.0.1, 10.0.0.1, [::ffff:169.254.169.254]) bloqués avant connexion.",
          "Approbation forgée avant clic humain rejetée (APPROVAL_PENDING_LOCAL_HUMAN) et rejeu bloqué (APPROVAL_ALREADY_CONSUMED).",
          "Origine forgée cross-site (https://evil-attacker.example) refusée HTTP 403 (anti-CSRF/CSWSH).",
          "Tentative d’escalade d’un jeton lecture seule Mode 2 refusée HTTP 403 ; localStorage === 0 && sessionStorage === 0.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
