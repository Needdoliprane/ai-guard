import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  ADMIN_PASS,
  ADMIN_USER,
  attachPageWatchdog,
  loginViaLocalToken,
  loginViaOidc,
  maybeSaveEvidenceScreenshot,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";

const GUARDPORT_URL = process.env.AI_GUARD_E2E_GUARDPORT_URL || "";
const RUNNER_TOKEN = process.env.AI_GUARD_E2E_RUNNER_TOKEN || "";
const LOCAL_OP_TOKEN = process.env.AI_GUARD_E2E_LOCAL_TOKEN || "";

function randomUUID(): string {
  return globalThis.crypto.randomUUID();
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function guardEvaluate(payload: Record<string, unknown>, profile = "unleash.guard_mapping.approval_v1") {
  const res = await fetch(`${GUARDPORT_URL}/v1/evaluate`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${RUNNER_TOKEN}`,
      "Content-Type": "application/json",
      "x-unleash-guard-contract": "unleash.guard.v1.1",
      "x-unleash-guard-mapping-profile": profile,
    },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  expect(res.status, `GuardPort /v1/evaluate HTTP ${res.status}: ${text}`).toBe(200);
  return JSON.parse(text) as {
    decision: string;
    evaluation_id: string;
    reason_code: string;
    reason_message: string;
    constraints?: Array<{ constraint_id: string; kind: string; parameters: Record<string, string> }>;
  };
}

async function buildPhase1Payload(evalId: string, branchSlug: string): Promise<Record<string, unknown>> {
  const resource = `git:repo:feat/${branchSlug}`;
  const intentDigest = `sha256:${await sha256Hex(`git_remote:git.push:${resource}`)}`;
  return {
    schema_version: "unleash.guard.v1.1",
    request_id: randomUUID(),
    authorization_evaluation_id: evalId,
    action_id: `action-${branchSlug}`,
    action_kind: "git_remote",
    verb: "git.push",
    subject: {
      kind: "invocation",
      canonical_key: "agent:0193a8c0-0004-7000-8000-0000000000e2",
      principal_id: "user:e2e-agent",
      cause_ref: "mission:0193a8c0-0005-7000-8000-0000000000e2",
      agent_id: "0193a8c0-0004-7000-8000-0000000000e2",
    },
    target_scope: `project:e2e-${branchSlug}`,
    resources: [resource],
    resource_count: 1,
    policy_digest: "sha256:" + "a".repeat(64),
    intent_digest: intentDigest,
    action_deadline_ms: Date.now() + 180_000,
    isolation_requirements: {
      mode: "strict",
      require_process_confinement: true,
      required_capabilities: ["filesystem_write_scoping"],
    },
    attributes: {},
  };
}

async function authenticateAdmin(page: Parameters<typeof loginViaOidc>[0]) {
  if (LOCAL_OP_TOKEN) {
    await loginViaLocalToken(page, LOCAL_OP_TOKEN, "administration");
  } else {
    await loginViaOidc(page, { username: ADMIN_USER, password: ADMIN_PASS }, "administration");
  }
}

test.describe("Approvals (real end-to-end decision), Sessions & Journal", () => {
  test("AUD-GUARD-008 & AUD-GUARD-001: real Phase 1 -> UI Approve & Deny -> F5 persistence -> GuardPort Phase 2", async ({
    page,
  }, testInfo) => {
    test.skip(
      !GUARDPORT_URL || !RUNNER_TOKEN,
      "Requires AI_GUARD_E2E_GUARDPORT_URL and AI_GUARD_E2E_RUNNER_TOKEN (run via front/e2e/run-approvals-ci-e2e.sh)",
    );

    const watchdog = await attachPageWatchdog(page);

    try {
      // 1. Create two real GuardPort v1.1 Phase 1 pending approval requests (including colon-scoped IDs for AUD-GUARD-007).
      const suffix = randomUUID().slice(0, 8);
      const approveEvalId = `unleash:eval:pw-approve-${suffix}`;
      const denyEvalId = `unleash:eval:pw-deny-${suffix}`;

      const p1ApprovePayload = await buildPhase1Payload(approveEvalId, `approve-${suffix}`);
      const p1DenyPayload = await buildPhase1Payload(denyEvalId, `deny-${suffix}`);

      const r1Approve = await guardEvaluate(p1ApprovePayload);
      expect(r1Approve.decision).toBe("require_approval");
      const approveDigest = r1Approve.constraints?.[0]?.parameters?.approval_digest;
      expect(approveDigest, "approval_v1 constraint digest must be emitted").toMatch(/^sha256:[0-9a-f]{64}$/);

      const r1Deny = await guardEvaluate(p1DenyPayload);
      expect(r1Deny.decision).toBe("require_approval");
      const denyDigest = r1Deny.constraints?.[0]?.parameters?.approval_digest;
      expect(denyDigest, "approval_v1 constraint digest must be emitted").toMatch(/^sha256:[0-9a-f]{64}$/);

      // 2. AUD-GUARD-001: Phase 2 BEFORE local human approval MUST be refused fail-closed.
      const prematurePhase2 = await guardEvaluate({
        ...p1ApprovePayload,
        request_id: randomUUID(),
        authorization_evaluation_id: `unleash:eval:pw-premature-${suffix}`,
        approval_resolution: {
          approval_id: `appr-premature-${suffix}`,
          previous_evaluation_id: approveEvalId,
          decision: "approved",
          actor_id: "user:untrusted-runner",
          decided_at_ms: Date.now(),
          approval_digest: approveDigest,
        },
      });
      expect(prematurePhase2.decision).toBe("deny");
      expect(prematurePhase2.reason_code).toBe("APPROVAL_PENDING_LOCAL_HUMAN");

      // 3. Authenticate in the real Dashboard and open Approvals view (zero soft conditionals).
      await authenticateAdmin(page);
      await Promise.all([
        page.waitForResponse((res) => res.url().endsWith("/api/v1/human/approvals") && res.status() === 200),
        page.getByTestId("nav-approvals").click(),
      ]);
      await expect(page.getByTestId("approvals-view")).toBeVisible();

      const pendingCards = page.getByTestId("approval-pending-card");
      await expect(pendingCards).toHaveCount(2, { timeout: 10_000 });

      // Inspect the first pending approval card via structured InspectionDrawer (zero raw JSON on facade)
      await pendingCards.first().getByTestId("approval-inspect-btn").click();
      await expect(page.getByTestId("approval-inspection-drawer")).toBeVisible();
      const pendingProofToggle = page.getByTestId("approval-inspection-drawer-crypto-proof").locator("button").first();
      await expect(pendingProofToggle).toHaveAttribute("aria-expanded", "false");
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("approval-inspection-drawer")).toBeHidden();

      // Identify the two specific cards via their unique project scope or inspection drawer:
      // Approve the card matching approveEvalId, Deny the card matching denyEvalId.
      const decideByEvalId = async (
        targetEvalId: string,
        scopeMarker: string,
        action: "approve" | "deny",
        reason: string,
      ) => {
        const count = await page.getByTestId("approval-pending-card").count();
        expect(count).toBeGreaterThan(0);
        let matchedIdx = -1;
        for (let i = 0; i < count; i += 1) {
          const cardText = await page.getByTestId("approval-pending-card").nth(i).innerText();
          if (cardText.includes(scopeMarker) || cardText.includes(targetEvalId)) {
            matchedIdx = i;
            break;
          }
        }
        expect(matchedIdx, `Could not find pending approval card for ${scopeMarker} (${targetEvalId})`).toBeGreaterThanOrEqual(0);

        const card = page.getByTestId("approval-pending-card").nth(matchedIdx);
        await card.getByTestId(action === "approve" ? "approval-approve-btn" : "approval-deny-btn").click();
        await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible();
        await page.getByTestId("approval-reason-input").fill(reason);

        const [decideRes] = await Promise.all([
          page.waitForResponse(
            (res) =>
              res.request().method() === "POST" &&
              res.url().includes(`/api/v1/human/approvals/${encodeURIComponent(targetEvalId)}/decide`),
          ),
          page.getByTestId("approval-confirm-dialog-confirm").click(),
        ]);
        expect(decideRes.status(), `POST .../decide for ${targetEvalId} must return 200`).toBe(200);
        await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden();
      };

      await decideByEvalId(
        approveEvalId,
        `e2e-approve-${suffix}`,
        "approve",
        "Validé en E2E Playwright (Mandat 32)",
      );
      await decideByEvalId(
        denyEvalId,
        `e2e-deny-${suffix}`,
        "deny",
        "Refusé en E2E Playwright (Mandat 32)",
      );

      // 4. Reload (F5) and verify both decisions persisted durably in decision history.
      await page.reload({ waitUntil: "domcontentloaded" });
      await authenticateAdmin(page);
      await Promise.all([
        page.waitForResponse((res) => res.url().endsWith("/api/v1/human/approvals") && res.status() === 200),
        page.getByTestId("nav-approvals").click(),
      ]);
      await expect(page.getByTestId("approval-pending-card")).toHaveCount(0);
      const historyRows = page.locator('[data-testid="approvals-view"] table tbody tr');
      await expect(historyRows).toHaveCount(2, { timeout: 10_000 });
      const historyText = await page.getByTestId("approvals-view").innerText();
      expect(historyText).toMatch(/Approuvée|Approved/);
      expect(historyText).toMatch(/Refusée|Denied/);
      await page.getByTestId("approval-history-inspect-btn").first().click();
      await expect(page.getByTestId("approval-inspection-drawer")).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("approval-inspection-drawer")).toBeHidden();

      // 5. Verify authoritative effect on GuardPort Phase 2 (Allow once -> replay Deny; Denied -> Deny).
      const phase2Approved = await guardEvaluate({
        ...p1ApprovePayload,
        request_id: randomUUID(),
        authorization_evaluation_id: `unleash:eval:pw-p2-ok-${suffix}`,
        approval_resolution: {
          approval_id: `appr-ok-${suffix}`,
          previous_evaluation_id: approveEvalId,
          decision: "approved",
          actor_id: "user:untrusted-runner",
          decided_at_ms: Date.now(),
          approval_digest: approveDigest,
        },
      });
      expect(phase2Approved.decision).toBe("allow");
      expect(phase2Approved.reason_code).toBe("APPROVAL_GRANTED");
      expect(phase2Approved.reason_message).not.toContain("untrusted-runner");

      const phase2Replay = await guardEvaluate({
        ...p1ApprovePayload,
        request_id: randomUUID(),
        authorization_evaluation_id: `unleash:eval:pw-p2-replay-${suffix}`,
        approval_resolution: {
          approval_id: `appr-ok-${suffix}`,
          previous_evaluation_id: approveEvalId,
          decision: "approved",
          actor_id: "user:untrusted-runner",
          decided_at_ms: Date.now(),
          approval_digest: approveDigest,
        },
      });
      expect(phase2Replay.decision).toBe("deny");
      expect(phase2Replay.reason_code).toBe("APPROVAL_ALREADY_CONSUMED");

      const phase2Denied = await guardEvaluate({
        ...p1DenyPayload,
        request_id: randomUUID(),
        authorization_evaluation_id: `unleash:eval:pw-p2-denied-${suffix}`,
        approval_resolution: {
          approval_id: `appr-denied-${suffix}`,
          previous_evaluation_id: denyEvalId,
          decision: "approved",
          actor_id: "user:untrusted-runner",
          decided_at_ms: Date.now(),
          approval_digest: denyDigest,
        },
      });
      expect(phase2Denied.decision).toBe("deny");
      expect(phase2Denied.reason_code).toBe("APPROVAL_DENIED");

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    }
  });

  test("verifies Sessions & Workers controls and Journal structured drawer + clean CSV/MD export", async ({
    page,
  }, testInfo) => {
    const watchdog = await attachPageWatchdog(page);

    try {
      await authenticateAdmin(page);

      // 1. Sessions & Workers view
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible();
      await expect(page.getByTestId("session-target-combobox")).toBeVisible();

      const emergencyStopBtn = page.getByTestId("session-emergency-stop-btn").first();
      if (await emergencyStopBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await emergencyStopBtn.click();
        await expect(page.getByTestId("session-stop-dialog")).toBeVisible();
        await page.getByTestId("session-stop-dialog-cancel").click();
        await expect(page.getByTestId("session-stop-dialog")).toBeHidden();
      }

      const psWizardBtn = page.getByTestId("ps-open-wizard-btn");
      if (await psWizardBtn.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await psWizardBtn.click();
        await expect(page.getByTestId("ps-wizard-step-1")).toBeVisible();
        await page.getByTestId("ps-wizard-next-btn").click();
        await expect(page.getByTestId("ps-wizard-step-2")).toBeVisible();
        await maybeSaveEvidenceScreenshot(page, "07-persistent-session-wizard");
        await page.keyboard.press("Escape");
      }

      // 2. Journal d'activité: filters + structured Inspection Drawer + clean CSV & Markdown export
      await Promise.all([
        page.waitForResponse((res) => res.url().includes("/api/v1/human/events/recent") && res.status() === 200),
        page.getByTestId("nav-journal").click(),
      ]);
      await expect(page.getByTestId("journal-view")).toBeVisible();

      await page.getByTestId("journal-filter-allow").click();
      await expect(page.getByTestId("journal-filter-allow")).toHaveAttribute("aria-pressed", "true");
      await page.getByTestId("journal-filter-all").click();

      await page.getByTestId("journal-search-input").fill("réseau");
      await page.getByTestId("journal-search-input").fill("");

      const inspectBtn = page.getByTestId("journal-inspect-btn").first();
      if (await inspectBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
        await inspectBtn.click();
        await expect(page.getByTestId("journal-inspection-drawer")).toBeVisible();
        const proofToggle = page.getByTestId("journal-inspection-drawer-crypto-proof").locator("button").first();
        await expect(proofToggle).toHaveAttribute("aria-expanded", "false");
        await maybeSaveEvidenceScreenshot(page, "08-journal-inspection-drawer");
        await page.keyboard.press("Escape");
        await expect(page.getByTestId("journal-inspection-drawer")).toBeHidden();
      }

      const exportMenu = page.getByTestId("journal-export-menu");
      if (await exportMenu.isEnabled().catch(() => false)) {
        await exportMenu.click();
        const csvDownloadPromise = page.waitForEvent("download");
        await page.getByTestId("journal-export-csv").click();
        const csvDownload = await csvDownloadPromise;
        expect(csvDownload.suggestedFilename()).toMatch(/^ai-guard-journal-\d{4}-\d{2}-\d{2}\.csv$/);
        const csvPath = await csvDownload.path();
        expect(csvPath).toBeTruthy();
        const csvContent = readFileSync(csvPath!, "utf8");
        expect(csvContent).toContain('"Date (UTC)"');
        expect(csvContent).not.toMatch(/GuardPort|Bearer\s+[A-Za-z0-9._-]{20,}/i);

        await exportMenu.click();
        const mdDownloadPromise = page.waitForEvent("download");
        await page.getByTestId("journal-export-md").click();
        const mdDownload = await mdDownloadPromise;
        expect(mdDownload.suggestedFilename()).toMatch(/^ai-guard-journal-\d{4}-\d{2}-\d{2}\.md$/);
        const mdPath = await mdDownload.path();
        expect(mdPath).toBeTruthy();
        const mdContent = readFileSync(mdPath!, "utf8");
        expect(mdContent).toContain("# ");
        expect(mdContent).not.toMatch(/GuardPort|Bearer\s+[A-Za-z0-9._-]{20,}/i);
      }

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    }
  });
});
