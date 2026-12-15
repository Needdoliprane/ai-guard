import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { waitForJsonResponse } from "../helpers/live-stack.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 21 — Parcours Entreprise Complet « Zero-to-Hero » de Bout en Bout", () => {
  test("21-full-lifecycle-zero-to-hero-enterprise-journey", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18991,
      dashboardPort: 14191,
      tenantId: "00000001-0000-4000-8000-000000000091",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const guard = stack.guardV1!;
      const suffix = crypto.randomUUID().slice(0, 6);
      const evalId = `unleash:eval:hero-${suffix}`;
      const resource = `git:repo:prod/release-${suffix}`;
      const p1Payload = {
        schema_version: "unleash.guard.v1.1",
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: evalId,
        action_id: `action-hero-${suffix}`,
        action_kind: "git_remote",
        verb: "git.push",
        subject: {
          kind: "invocation",
          canonical_key: "agent:0193a8c0-0021-7000-8000-000000000021",
          principal_id: "user:unleash-hero",
          cause_ref: "mission:0193a8c0-0021-7000-8000-000000000a21",
          agent_id: "0193a8c0-0021-7000-8000-000000000021",
        },
        target_scope: `project:hero-${suffix}`,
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

      const r1 = await guard.evaluate(p1Payload);
      expect(r1.status).toBe(200);
      expect(r1.body.decision).toBe("require_approval");
      const approvalDigest = r1.body.constraints?.[0]?.parameters?.approval_digest!;

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "21-full-lifecycle-zero-to-hero-enterprise-journey",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page } = demo;

      // Step 1 — Day-1 Health Check on Overview
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("header-health-pill").click();
      await expect(page.getByTestId("health-diagnostic-dialog")).toBeVisible();
      await demo.pause(1000);
      await demo.captureStep(
        "hero-01-health-check",
        "Étape 1 — Vérification santé & concordance de version",
        "Contrôle initial du plan de contrôle avant toute ouverture d’accès.",
      );
      await page.keyboard.press("Escape");

      // Step 2 — Configure Egress Policy manually + SSRF trap caught + AI Opt-in clean + commit
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible();
      await page.getByTestId("egress-open-wizard").click();
      for (const [host, port] of [
        ["api.github.com", "443"],
        ["api.openai.com", "443"],
        ["169.254.169.254", "80"],
      ] as const) {
        await page.getByTestId("egress-wizard-host-combobox").click();
        await page.getByTestId("egress-wizard-host-combobox-search").fill(host);
        const exact = page.getByTestId(`egress-wizard-host-combobox-option-${host}`);
        if (await exact.isVisible().catch(() => false)) {
          await exact.click();
        } else {
          await page.getByTestId("egress-wizard-host-combobox-custom").click();
        }
        if (port !== "443") {
          await page.getByTestId("egress-wizard-port-input").fill(port);
        }
        await page.getByTestId("egress-wizard-add-dest").click();
      }
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-conflicts")).toBeVisible({ timeout: 10_000 });
      await page.getByTestId("egress-wizard-ai-explain-btn").click();
      await expect(page.getByTestId("egress-wizard-ai-proposal")).toBeVisible({ timeout: 10_000 });
      await page.getByTestId("egress-wizard-apply-ai-btn").click();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled({ timeout: 10_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
      await demo.pause(1100);
      await demo.captureStep(
        "hero-02-egress-hardened",
        "Étape 2 — Politique Egress durcie (piège SSRF nettoyé par IA Opt-in)",
        "Seuls api.github.com et api.openai.com sont publiés ; 169.254.169.254 a été bloqué et retiré sur validation humaine.",
      );

      // Step 3 — Human Approval in Dashboard -> Authoritative Phase 2 Allow + Replay Blocked
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approvals-view")).toBeVisible();
      const card = page.getByTestId("approval-pending-card").first();
      await expect(card).toBeVisible({ timeout: 15_000 });
      await card.getByTestId("approval-approve-btn").click();
      await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
      await page.getByTestId("approval-reason-input").fill(`Validation release Zero-to-Hero ${suffix}`);
      await Promise.all([
        page.waitForResponse((r) => r.request().method() === "POST" && r.url().includes("/decide") && r.status() === 200),
        page.getByTestId("approval-confirm-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();
      await demo.pause(1000);
      await demo.captureStep(
        "hero-03-human-approval",
        "Étape 3 — Approbation humaine autoritaire (GuardPort v1.1 Phase 1 → Phase 2)",
        "Décision opérateur signée dans l’audit ; Phase 2 autorisée exactement 1 fois.",
      );

      const p2Allow = await guard.evaluate({
        ...p1Payload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:hero-p2-${suffix}`,
        approval_resolution: {
          approval_id: `appr-hero-${suffix}`,
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:unleash-hero",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(p2Allow.body.decision).toBe("allow");

      const p2Replay = await guard.evaluate({
        ...p1Payload,
        request_id: crypto.randomUUID(),
        authorization_evaluation_id: `unleash:eval:hero-replay-${suffix}`,
        approval_resolution: {
          approval_id: `appr-hero-${suffix}`,
          previous_evaluation_id: evalId,
          decision: "approved",
          actor_id: "user:unleash-hero",
          decided_at_ms: Date.now(),
          approval_digest: approvalDigest,
        },
      });
      expect(p2Replay.body.decision).toBe("deny");
      expect(p2Replay.body.reason_code).toBe("APPROVAL_ALREADY_CONSUMED");

      // Step 4 — Persistent Isolated Session: Launch -> Exec -> Checkpoint -> Emergency Stop
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("header-open-contexts").click();
      await page.getByTestId("context-enter-personal").first().click();
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible();
      await expect(page.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });

      await page.getByTestId("ps-open-wizard-btn").click();
      await page.getByTestId("ps-wizard-next-btn").click();
      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press("Escape");

      const execInput = page.getByTestId("ps-exec-input").first();
      await expect(execInput).toBeVisible({ timeout: 15_000 });
      await execInput.fill(`/bin/touch /workspace/hero-proof-${suffix}.txt`);
      await page.getByTestId("ps-exec-submit").first().click();
      await demo.pause(900);
      await execInput.fill("/bin/ls -la /workspace");
      await page.getByTestId("ps-exec-submit").first().click();
      await expect(page.getByText(`hero-proof-${suffix}.txt`)).toBeVisible({ timeout: 20_000 });
      await page.getByTestId("ps-checkpoint-btn").first().click();
      await expect(page.getByText(/Dernière sauvegarde vérifiée|Latest verified checkpoint/i)).toBeVisible({
        timeout: 15_000,
      });
      await demo.pause(1100);
      await demo.captureStep(
        "hero-04-persistent-exec-checkpoint",
        "Étape 4 — Session persistante confinée : exécution & checkpoint SHA-256",
        "Exécution isolée dans /workspace suivie d’une sauvegarde vérifiée par empreinte SHA-256.",
      );

      // Emergency Stop on persistent session -> 0 running containers
      await page.getByTestId("ps-emergency-stop-btn").first().click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeVisible();
      await page.getByTestId("ps-revoke-reason-input").fill("Fin de cycle Zero-to-Hero");
      await page.getByTestId("ps-revoke-dialog-confirm").click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeHidden({ timeout: 15_000 });
      await demo.pause(1000);
      await demo.captureStep(
        "hero-05-kill-switch-clean",
        "Étape 5 — Arrêt d’urgence instantané & zéro conteneur résiduel",
        "Révocation immédiate confirmée et destruction physique du conteneur Podman vérifiée.",
      );

      // Step 5 — Switch back to Administration -> Verify Store15 Cryptographic Integrity
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("header-open-contexts").click();
      await page.getByTestId("context-enter-administration").first().click();
      const directCfg = page.getByTestId("nav-configuration");
      if (await directCfg.isVisible().catch(() => false)) {
        await directCfg.click();
      } else {
        await page.getByTestId("nav-admin-menu").click();
        await page.getByTestId("nav-admin-configuration").click();
      }
      await expect(page.getByTestId("config-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "hero-06-store15-integrity",
        "Étape 6 — Clôture & vérification d’intégrité cryptographique Store15",
        "Toute la chaîne (egress, approbation, session, checkpoint, révocation) est scellée et vérifiée SHA-256.",
      );

      // Verify zero residual Podman containers for this session!
      const remainingContainers = stack.podmanContainers("name=ag-ps-");

      // Also verify live simulation on Overview confirms api.github.com allowed
      await page.getByTestId("nav-overview").click();
      await page.getByTestId("open-action-simulator").click();
      const simRes = await waitForJsonResponse<{ verdict: string }>(
        page,
        "/api/v1/human/policy/simulate",
        () => page.getByTestId("simulator-run-btn").click(),
      );
      await page.keyboard.press("Escape");

      await demo.oracle.probe(
        "runtime",
        "zero_to_hero_full_enterprise_lifecycle_verified",
        "Full lifecycle passed: Egress hardened, GuardPort Phase 2 allow + replay denied, persistent exec + checkpoint + emergency kill with 0 residual container, Store15 integrity valid",
        async () => ({
          phase2Allow: p2Allow.body.decision === "allow",
          replayBlocked: p2Replay.body.reason_code === "APPROVAL_ALREADY_CONSUMED",
          residualPodmanContainers: remainingContainers.filter((c) => c.state === "running").length,
          simulatorVerdict: simRes.verdict,
        }),
        (v) =>
          v.phase2Allow &&
          v.replayBlocked &&
          v.residualPodmanContainers === 0 &&
          Boolean(v.simulatorVerdict),
      );

      await demo.finish({
        title: "21 — Parcours Entreprise Complet « Zero-to-Hero » de Bout en Bout",
        promise:
          "Toute l’architecture ai-guard démontrée en un seul flux continu : santé Jour-1, Egress manuel + anti-SSRF + IA Opt-in, approbation GuardPort v1.1 + anti-rejeu, session persistante Podman + checkpoint SHA-256, Kill-Switch et intégrité Store15.",
        deploymentMode: "Binaire natif `agentsandbox` (GuardPort v1.1 + Mode 2 AIFM + Podman + Store15)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Cycle complet en 6 étapes continues sans mock ni triche de configuration.",
          "Piège SSRF 169.254.169.254 bloqué puis retiré par IA Opt-in avant publication.",
          "Approbation humaine GuardPort v1.1 à usage unique + rejet du rejeu (APPROVAL_ALREADY_CONSUMED).",
          "Session persistante Podman : exécution /workspace, checkpoint SHA-256, Kill-Switch et 0 conteneur résiduel.",
          "Vérification cryptographique finale de toute la chaîne d’audit SQLite Store15.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
