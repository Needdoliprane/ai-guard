import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  DEMO_LIVE_URL,
  openLocalTokenDemoSession,
  openOidcDemoSession,
  resolveDemoCredentials,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function buildPhase1Payload(evalId: string, slug: string): Record<string, unknown> {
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
      canonical_key: "agent:0193a8c0-0005-7000-8000-000000000005",
      principal_id: "user:unleash-worker-demo",
      cause_ref: "mission:0193a8c0-0005-7000-8000-0000000000a5",
      agent_id: "0193a8c0-0005-7000-8000-000000000005",
    },
    target_scope: `project:demo-${slug}`,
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

test.describe("Demo 05 — Approbation humaine réelle (GuardPort v1.1 Phase 1 → Dashboard → Phase 2) & JEV", () => {
  test.setTimeout(180_000);

  test("05-human-approval-and-jev", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18885,
      dashboardPort: 14085,
      tenantId: "entreprise-a-approvals",
      enableGuardV1: true,
    });

    try {
      const guard = stack.guardV1!;
      const suffix = crypto.randomUUID().slice(0, 6);
      const approveEvalId = `unleash:eval:demo-approve-${suffix}`;
      const denyEvalId = `unleash:eval:demo-deny-${suffix}`;

      const p1Approve = buildPhase1Payload(approveEvalId, `approve-${suffix}`);
      const p1Deny = buildPhase1Payload(denyEvalId, `deny-${suffix}`);

      // Phase 1 GuardPort v1.1 -> require_approval (two pending actions: one to Approve, one to Deny)
      const r1Approve = await guard.evaluate(p1Approve);
      expect(r1Approve.status).toBe(200);
      expect(r1Approve.body.decision).toBe("require_approval");
      const approveDigest = r1Approve.body.constraints?.[0]?.parameters?.approval_digest;
      expect(approveDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

      const r1Deny = await guard.evaluate(p1Deny);
      expect(r1Deny.status).toBe(200);
      expect(r1Deny.body.decision).toBe("require_approval");
      const denyDigest = r1Deny.body.constraints?.[0]?.parameters?.approval_digest;
      expect(denyDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

      // Fail-closed proof BEFORE human decision: premature Phase 2 MUST be refused
      const premature = await guard.evaluate({
        ...p1Approve,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:demo-premature-${suffix}`,
        approval_resolution: {
          approval_id: `appr-premature-${suffix}`,
          previous_evaluation_id: approveEvalId,
          decision: "approved",
          actor_id: "user:untrusted-worker",
          decided_at_ms: Date.now(),
          approval_digest: approveDigest,
        },
      });
      expect(premature.body.decision).toBe("deny");
      expect(premature.body.reason_code).toBe("APPROVAL_PENDING_LOCAL_HUMAN");

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "05-human-approval-and-jev",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page } = demo;

      // 1. Navigate to Validations -> 2 pending real GuardPort v1.1 requests visible!
      await Promise.all([
        page.waitForResponse((res) => res.url().endsWith("/api/v1/human/approvals") && res.status() === 200),
        page.getByTestId("nav-approvals").click(),
      ]);
      await expect(page.getByTestId("approval-pending-card")).toHaveCount(2, { timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "approvals-pending-queue",
        "Demandes d’approbation réelles en attente (Phase 1 GuardPort v1.1)",
        "Deux actions sensibles interceptées avant effet apparaissent en temps réel avec contexte humain sans JSON brut.",
      );

      // 2. Open Structured Inspection Drawer on first card (cryptographic proof collapsed by default)
      await page.getByTestId("approval-inspect-btn").first().click();
      await expect(page.getByTestId("approval-inspection-drawer")).toBeVisible();
      await demo.pause(1200);
      await demo.captureStep(
        "approval-inspection-drawer",
        "Tiroir d’inspection structuré avant décision humaine",
        "Résumé qui / quoi / périmètre lisible en façade ; l’empreinte canonique SHA-256 reste repliée dans Preuve cryptographique.",
      );
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("approval-inspection-drawer")).toBeHidden();

      // 3. Approve card matching approveEvalId & Deny card matching denyEvalId
      const decideCard = async (marker: string, action: "approve" | "deny", reason: string) => {
        const cards = page.getByTestId("approval-pending-card");
        const count = await cards.count();
        let idx = -1;
        for (let i = 0; i < count; i += 1) {
          if ((await cards.nth(i).innerText()).includes(marker)) {
            idx = i;
            break;
          }
        }
        expect(idx).toBeGreaterThanOrEqual(0);
        await cards.nth(idx).getByTestId(action === "approve" ? "approval-approve-btn" : "approval-deny-btn").click();
        await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
        await page.getByTestId("approval-reason-input").fill(reason);
        await demo.pause(900);
        await Promise.all([
          page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
          page.getByTestId("approval-confirm-dialog-confirm").click(),
        ]);
        await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();
      };

      await decideCard(`demo-approve-${suffix}`, "approve", "Release vérifiée — approbation opérateur nominative");
      await decideCard(`demo-deny-${suffix}`, "deny", "Push non planifié — refusé par l’opérateur");
      await demo.pause(1200);
      await demo.captureStep(
        "approvals-decisions-recorded",
        "Décisions humaines enregistrées (1 Approuvée · 1 Refusée)",
        "Les deux décisions basculent immédiatement dans l’historique audité avec motif explicite.",
      );

      // 4. Verify authoritative Phase 2 verdicts directly on GuardPort v1.1!
      const p2Allow = await guard.evaluate({
        ...p1Approve,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:demo-p2-allow-${suffix}`,
        approval_resolution: {
          approval_id: `appr-ok-${suffix}`,
          previous_evaluation_id: approveEvalId,
          decision: "approved",
          actor_id: "user:untrusted-worker",
          decided_at_ms: Date.now(),
          approval_digest: approveDigest,
        },
      });
      expect(p2Allow.body.decision).toBe("allow");
      expect(p2Allow.body.reason_code).toBe("APPROVAL_GRANTED");

      // Single-use replay protection: reusing the same approval MUST fail closed!
      const p2Replay = await guard.evaluate({
        ...p1Approve,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:demo-p2-replay-${suffix}`,
        approval_resolution: {
          approval_id: `appr-ok-${suffix}`,
          previous_evaluation_id: approveEvalId,
          decision: "approved",
          actor_id: "user:untrusted-worker",
          decided_at_ms: Date.now(),
          approval_digest: approveDigest,
        },
      });
      expect(p2Replay.body.decision).toBe("deny");
      expect(p2Replay.body.reason_code).toBe("APPROVAL_ALREADY_CONSUMED");

      // Denied approval MUST remain denied in Phase 2!
      const p2Denied = await guard.evaluate({
        ...p1Deny,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:demo-p2-denied-${suffix}`,
        approval_resolution: {
          approval_id: `appr-deny-${suffix}`,
          previous_evaluation_id: denyEvalId,
          decision: "approved",
          actor_id: "user:untrusted-worker",
          decided_at_ms: Date.now(),
          approval_digest: denyDigest,
        },
      });
      expect(p2Denied.body.decision).toBe("deny");
      expect(p2Denied.body.reason_code).toBe("APPROVAL_DENIED");

      // Oracle 2 — Partner GuardPort v1.1 + durable SQLite human approval parity
      await demo.oracle.probe(
        "partner",
        "guardport_v1_approval_single_use_and_fail_closed",
        "premature=deny, approved=allow once, replay=APPROVAL_ALREADY_CONSUMED, denied=APPROVAL_DENIED",
        () => ({
          premature: premature.body.reason_code,
          p2Allow: `${p2Allow.body.decision}:${p2Allow.body.reason_code}`,
          p2Replay: `${p2Replay.body.decision}:${p2Replay.body.reason_code}`,
          p2Denied: `${p2Denied.body.decision}:${p2Denied.body.reason_code}`,
        }),
        (v) =>
          v.premature === "APPROVAL_PENDING_LOCAL_HUMAN" &&
          v.p2Allow === "allow:APPROVAL_GRANTED" &&
          v.p2Replay === "deny:APPROVAL_ALREADY_CONSUMED" &&
          v.p2Denied === "deny:APPROVAL_DENIED",
      );

      await demo.oracle.probe(
        "backend",
        "approvals_queue_empty_after_decisions_and_server_refresh",
        "after explicit server refresh, 0 pending approvals remain and decisions persist durably",
        async () => {
          await Promise.all([
            page.waitForResponse((res) => res.url().endsWith("/api/v1/human/approvals") && res.status() === 200),
            page.getByTestId("nav-refresh-btn").click(),
          ]);
          await demo.pause(400);
          const pendingCount = await page.getByTestId("approval-pending-card").count();
          const bodyText = (await page.getByTestId("approvals-view").innerText()).toLowerCase();
          return {
            pendingCount,
            hasRecordedReasons:
              bodyText.includes("release") || bodyText.includes("approuv") || bodyText.includes("approved"),
          };
        },
        (v) => v.pendingCount === 0 && v.hasRecordedReasons,
      );

      // 5. Cross-verify real TypeSafe JEV engine configuration live on ai-guard-live!
      const jevCtx = await openOidcDemoSession(browser, {
        slug: "05-human-approval-and-jev/.tmp-jev",
        baseUrl: DEMO_LIVE_URL,
        credentials: resolveDemoCredentials("local", "admin-entreprise-a"),
        preferredMode: "administration",
      });
      try {
        await jevCtx.page.getByTestId("nav-admin-menu").click();
        await jevCtx.page.getByTestId("nav-admin-configuration").click();
        await expect(jevCtx.page.getByTestId("config-view")).toBeVisible();
        await jevCtx.pause(900);
        await jevCtx.page.screenshot({
          path: `${demo.stepsDir}/04-jev-engine-live.png`,
          fullPage: false,
        });
        demo.steps.push({
          index: 4,
          filename: "04-jev-engine-live.png",
          title: "Moteur sémantique JEV Réel (`jev-latest`) actif sur `ai-guard-live`",
          detail: "Posture de décision sémantique JEV Réel vérifiée en parallèle sur la stack Entreprise.",
        });
        await jevCtx.watchdog.assertClean();
      } finally {
        await jevCtx.context.close();
        const { rmSync } = await import("node:fs");
        rmSync(`${demo.outDir}/.tmp-jev`, { recursive: true, force: true });
      }

      await demo.finish({
        title: "05 — Approbation humaine réelle (GuardPort v1.1 Phase 1 → Dashboard → Phase 2) & JEV",
        promise:
          "Boucle d’approbation cryptographique complète de bout en bout (Phase 1 `require_approval` → décision humaine Approve/Deny dans le Dashboard → Phase 2 `allow` à usage unique / refus rejeu / refus nié côté Unleash) et moteur sémantique JEV Réel.",
        deploymentMode: "Natif `agentsandbox gateway --guard-v1-config` + vérification JEV Réel sur `ai-guard-live`",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Phase 1 GuardPort v1.1 : deux actions sensibles interceptées avec `approval_digest` canonique ; Phase 2 prématurée refusée (`APPROVAL_PENDING_LOCAL_HUMAN`).",
          "Décisions humaines nominatives dans `Validations` (1 Approuvée + 1 Refusée) avec tiroir structuré sans JSON brut.",
          "Phase 2 vérifiée côté Unleash : `APPROVAL_GRANTED` à usage unique, rejeu bloqué (`APPROVAL_ALREADY_CONSUMED`), action refusée bloquée (`APPROVAL_DENIED`).",
          "Moteur sémantique JEV Réel (`jev-latest`) vérifié actif en parallèle sur `ai-guard-live`.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
