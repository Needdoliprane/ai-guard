import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 28 — GuardPort v1.1 Cryptographique : Falsification Bloquée, Approbation Humaine & Anti-Rejeu", () => {
  test.setTimeout(180_000);

  test("28-guardport-v11-crypto-replay-tamper-et-approval-race", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18998,
      dashboardPort: 14198,
      tenantId: "asterive-guardport-m55",
      enableGuardV1: true,
      enableAifmMode2: false,
    });

    try {
      const guard = stack.guardV1!;
      const marker = `OVPT-GUARD-M28-${Date.now().toString(36).toUpperCase()}`;

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "28-guardport-v11-crypto-replay-tamper-et-approval-race",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. GuardPort v1.1 Phase 1 -> require_approval
      const evalId = `unleash:eval:m28-${crypto.randomUUID().slice(0, 8)}`;
      const resource = `repo:prod-billing/release:${marker}`;
      const basePayload = {
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: evalId,
        action_id: "action-prod-push",
        action_kind: "git_remote",
        verb: "git.push",
        subject: {
          kind: "invocation",
          canonical_key: "agent:0193a8c0-0028-7000-8000-000000000028",
          principal_id: "user:release-bot",
          cause_ref: `release:${marker}`,
          agent_id: "0193a8c0-0028-7000-8000-000000000028",
        },
        target_scope: "project:prod-billing",
        resources: [resource],
        resource_count: 1,
        policy_digest: `sha256:${sha256Hex("m28-policy")}`,
        intent_digest: `sha256:${sha256Hex(`git_remote:git.push:${resource}`)}`,
        action_deadline_ms: Date.now() + 180_000,
        isolation_requirements: {
          mode: "strict",
          require_process_confinement: true,
          required_capabilities: ["filesystem_write_scoping"],
        },
        attributes: {},
      };

      const p1 = await guard.evaluate(basePayload);
      expect(p1.status).toBe(200);
      expect(p1.body.decision).toBe("require_approval");
      const approvalDigest = p1.body.constraints?.[0]?.parameters?.approval_digest as string;
      expect(approvalDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

      // 2. Attack 1: Premature / forged approval BEFORE human decision MUST be denied fail-closed!
      const forged = await guard.evaluate({
        ...basePayload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:m28-forged-${crypto.randomUUID().slice(0, 8)}`,
        approval_resolution: {
          approval_id: "appr-forged-001",
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:attacker",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(forged.body.decision).not.toBe("allow");

      await oracle.probe(
        "partner",
        "guardport_forged_premature_approval_blocked",
        "forged approval before human decision != allow",
        async () => ({ status: forged.status, decision: forged.body.decision, reason: forged.body.reason_code }),
        (v) => v.decision !== "allow",
      );

      // 3. Open Approvals view -> inspect pending request -> approve with explicit human reason
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "guardport-01-pending-approval",
        "Phase 1 — Demande critique GuardPort v1.1 en attente (forge prématurée bloquée)",
        "Toute tentative d’exécution avant approbation humaine nominative est rejetée fail-closed.",
      );

      await page.getByTestId("approval-approve-btn").first().click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page.getByTestId("approval-reason-input").fill(`Validation release M28 (${marker}) — consommation unique`);
      await demo.pause(900);
      await demo.captureStep(
        "guardport-02-human-decision-dialog",
        "Phase 2 — Décision nominative motivée dans le contrôle",
        "L’approbation est liée de manière atomique à l’empreinte SHA-256 exacte de l’action.",
      );
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();

      // 4. Phase 2 GuardPort ALLOW (exact 1 consumption) + Attack 2: Replay MUST be denied!
      const p2 = await guard.evaluate({
        ...basePayload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:m28-p2-${crypto.randomUUID().slice(0, 8)}`,
        approval_resolution: {
          approval_id: "appr-real-001",
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:release-bot",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(p2.status).toBe(200);
      expect(p2.body.decision).toBe("allow");

      const replay = await guard.evaluate({
        ...basePayload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:m28-replay-${crypto.randomUUID().slice(0, 8)}`,
        approval_resolution: {
          approval_id: "appr-real-001",
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:release-bot",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(replay.body.decision).not.toBe("allow");

      await oracle.probe(
        "partner",
        "guardport_single_use_allow_then_replay_denied",
        "phase2=allow, replay!=allow (at-most-once atomic consumption)",
        async () => ({
          phase2: p2.body.decision,
          replay: replay.body.decision,
          replayReason: replay.body.reason_code,
        }),
        (v) => v.phase2 === "allow" && v.replay !== "allow",
      );

      // 5. Inspect Activity Journal proving every attempt (forged, approved, consumed, replay blocked) is traced
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "guardport-03-journal-crypto-proof",
        "Phase 3 — Traçabilité complète (approbation, consommation unique & blocage rejeu)",
        "Chaque évaluation GuardPort v1.1 est horodatée et chaînée dans Store15.",
      );

      await demo.finish({
        title: "28 — GuardPort v1.1 Cryptographique : Falsification Bloquée, Approbation Humaine & Anti-Rejeu",
        promise:
          "Garantie cryptographique at-most-once : toute approbation forgée ou rejouée est rejetée fail-closed par Rust, seule la décision humaine nominative accorde un unique effet.",
        deploymentMode: "Binaire natif `agentsandbox` (GuardPort v1.1 + Store15)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Attaque 1 : approbation forgée prématurée rejetée fail-closed avant validation humaine.",
          "Approbation nominative motivée dans le Dashboard liée au digest SHA-256 exact.",
          "Consommation unique (`allow`) suivie d’une Attaque 2 par rejeu immédiatement rejetée.",
          "Traçabilité complète visible dans le Journal d’activité chaîné Store15.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
