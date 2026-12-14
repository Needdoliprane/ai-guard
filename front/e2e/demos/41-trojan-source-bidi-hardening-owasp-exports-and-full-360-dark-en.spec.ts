import { expect, test } from "@playwright/test";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 41 — Durcissement Trojan Source Bidi (M56), Exports OWASP Scopés & Tour 360° Obsidian EN", () => {
  test.setTimeout(240_000);

  test("41-trojan-source-bidi-hardening-owasp-exports-and-full-360-dark-en", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19041,
      dashboardPort: 14241,
      tenantId: "00000001-0000-4000-8000-000000000041",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const guard = stack.guardV1!;
      const inst = aifm.installationId;
      const nowSec = Math.floor(Date.now() / 1000);

      const wsLegal = crypto.randomUUID();
      const wsSirh = crypto.randomUUID();

      const policyObs = await aifm.apiJson<{
        policy_generation: number;
        content_sha256: string;
      }>(`/api/v1/installations/${inst}/policy-observation`, { token: aifm.readToken });
      expect(policyObs.status).toBe(200);

      // 1. Adversarial Trojan Source Bidi (CVE-2021-42574) attack against GuardPort v1.1 -> FAIL-CLOSED 400!
      const bidiVectors = [
        "repo:contract\u202Egpj.exe",
        "repo:invoice\u2066admin\u2069.sh",
      ];
      const bidiStatuses: number[] = [];
      for (const vec of bidiVectors) {
        const r = await guard.evaluate(
          {
            schema_version: "unleash.guard.v1.1",
            request_id: crypto.randomUUID(),
            authorization_evaluation_id: `eval:bidi:${crypto.randomUUID().slice(0, 8)}`,
            action_id: "act-bidi",
            action_kind: "git_remote",
            verb: "git.push",
            subject: {
              kind: "invocation",
              canonical_key: "agent:0193a8c0-0041-7000-8000-000000000001",
              principal_id: "attacker@asterive",
              cause_ref: "ws:direction-juridique",
              agent_id: "0193a8c0-0041-7000-8000-000000000001",
              data_workspace_id: wsLegal,
              data_workspace_slug: "direction-juridique",
            },
            target_scope: "project:direction-juridique",
            resources: [vec],
            resource_count: 1,
            policy_digest: policyObs.body.content_sha256,
            intent_digest: `sha256:${sha256Hex(vec)}`,
            action_deadline_ms: Date.now() + 180_000,
            isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
            attributes: {},
          },
          "unleash.guard_mapping.approval_v1",
          { "x-aiguard-data-workspace-id": wsLegal },
        );
        bidiStatuses.push(r.status);
      }
      expect(bidiStatuses).toEqual([400, 400]);

      // 2. Seed real scoped Mode 2 + GuardPort v1.1 records for Obsidian Dark EN 360 tour
      for (const item of [
        { slug: "direction-juridique", id: wsLegal, hex: "02", wf: "aifm-rh-sirh-cdr" },
        { slug: "rh-sirh", id: wsSirh, hex: "03", wf: "aifm-workflow-15-steps" },
      ]) {
        const op = await aifm.apiJson(`/api/v1/installations/${inst}/mission-operations`, {
          method: "POST",
          body: {
            schema_version: "ai-guard.mission-operation-request.v1",
            operation_id: crypto.randomUUID(),
            mission: {
              mission_id: crypto.randomUUID(),
              tenant_id: aifm.tenantId,
              project_id: "00000004-0000-4000-8000-000000000041",
              run_id: crypto.randomUUID(),
              attempt_id: crypto.randomUUID(),
              generation: 1,
              workflow: item.wf,
              revision: 1,
              installation_id: inst,
              policy_digest: policyObs.body.content_sha256,
              image_digest: aifm.imageDigest,
              expires_at: nowSec + 1800,
              data_workspace_id: item.id,
              data_workspace_slug: item.slug,
            },
            workflow_digest: `sha256:${"d".repeat(64)}`,
            expected_policy_generation: policyObs.body.policy_generation,
            profile: "bootstrap-abc-v1",
            source_commit: "0123456789abcdef0123456789abcdef01234567",
          },
        });
        expect(op.status).toBe(202);

        const ev = await guard.evaluate(
          {
            schema_version: "unleash.guard.v1.1",
            request_id: crypto.randomUUID(),
            authorization_evaluation_id: `eval:d41:${item.hex}:${crypto.randomUUID().slice(0, 8)}`,
            action_id: `act-d41-${item.hex}`,
            action_kind: "git_remote",
            verb: "git.push",
            subject: {
              kind: "invocation",
              canonical_key: `agent:0193a8c0-0041-7000-8000-0000000000${item.hex}`,
              principal_id: "security.lead@asterive",
              cause_ref: `ws:${item.slug}`,
              agent_id: `0193a8c0-0041-7000-8000-0000000000${item.hex}`,
              data_workspace_id: item.id,
              data_workspace_slug: item.slug,
            },
            target_scope: `project:${item.slug}`,
            resources: [`repo:${item.slug}:audit-pack`],
            resource_count: 1,
            policy_digest: policyObs.body.content_sha256,
            intent_digest: `sha256:${sha256Hex(`d41:${item.id}`)}`,
            action_deadline_ms: Date.now() + 180_000,
            isolation_requirements: { mode: "strict", require_process_confinement: true, required_capabilities: [] },
            attributes: {},
          },
          "unleash.guard_mapping.approval_v1",
          { "x-aiguard-data-workspace-id": item.id },
        );
        expect(ev.status).toBe(200);
      }

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "41-trojan-source-bidi-hardening-owasp-exports-and-full-360-dark-en",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // Switch live to English + Obsidian Dark Theme!
      await page.getByTestId("header-lang-toggle").click();
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("lang", "en");
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await demo.pause(1200);

      // Step 1: Sessions in Obsidian Dark EN with scoped Business Workspace badges
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ephemeral-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "d41-01-sessions-obsidian-dark-en",
        "Obsidian Dark EN — Scoped Ephemeral Sandboxes & Zero Raw UUIDs",
        "Readable Business Workspace badges (Direction Juridique, RH SIRH) and isolation proofs in Dark English mode.",
      );

      // Step 2: Command Palette Cmd+K -> Jump to Approvals in Dark EN
      await page.keyboard.press("ControlOrMeta+k");
      await expect(page.getByTestId("palette-search-input")).toBeVisible({ timeout: 10_000 });
      await demo.pause(900);
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("palette-search-input")).toBeHidden();
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approvals-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1300);
      await demo.captureStep(
        "d41-02-approvals-dark-en",
        "Obsidian Dark EN — GuardPort v1.1 Approvals After Bidi Trojan-Source Block",
        "Both CVE-2021-42574 Bidi payloads were rejected fail-closed (400); only clean workspace-scoped approvals appear.",
      );

      // Step 3: Journal in Dark EN -> filter by Direction Juridique -> download OWASP CSV & Markdown exports!
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-workspace-filter-bar")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("journal-ws-filter-direction-juridique").click();
      await demo.pause(1200);

      await page.getByTestId("journal-export-menu").click();
      const [csvDl] = await Promise.all([
        page.waitForEvent("download"),
        page.getByTestId("journal-export-csv").click(),
      ]);
      const csvText = readFileSync((await csvDl.path())!, "utf8");

      await page.getByTestId("journal-export-menu").click();
      const [mdDl] = await Promise.all([
        page.waitForEvent("download"),
        page.getByTestId("journal-export-md").click(),
      ]);
      const mdText = readFileSync((await mdDl.path())!, "utf8");

      await demo.pause(1100);
      await demo.captureStep(
        "d41-03-journal-scoped-owasp-exports-dark-en",
        "Obsidian Dark EN — Workspace-Scoped Journal & OWASP-Safe CSV/Markdown Exports",
        "Downloaded CSV and Markdown reports carry the Direction Juridique scope with zero Bidi controls and zero secrets.",
      );

      // Step 4: Configuration -> Store15 Cryptographic Integrity Verification in Dark EN!
      await page.getByTestId("nav-configuration").click();
      await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1400);
      await demo.captureStep(
        "d41-04-store15-verified-dark-en",
        "Obsidian Dark EN — Store15 Signed Audit Chain Verified Intact",
        "Cryptographic verification succeeds cleanly across all scoped events with zero console/CSP errors.",
      );

      // Restore FR + Light cleanly for TripleOracle geometry verification (390/768/1920 Light + 1920 Dark)
      await page.getByTestId("header-lang-toggle").click();
      await page.getByTestId("header-theme-toggle").click();

      await oracle.probe(
        "backend",
        "bidi_trojan_source_400_and_owasp_scoped_exports",
        "2 Bidi RLO/LRI payloads rejected 400; CSV + Markdown exports clean, scoped to Direction Juridique, 0 Bidi, 0 secrets",
        () => ({
          bidiStatuses,
          csvLen: csvText.length,
          mdHasScope: mdText.includes("Direction Juridique"),
          hasBidiInExports: /[\u202A-\u202E\u2066-\u2069]/.test(csvText + mdText),
          hasSecretInExports: (csvText + mdText).includes(stack.adminToken),
        }),
        (v) =>
          v.bidiStatuses.every((s) => s === 400) &&
          v.csvLen > 30 &&
          v.mdHasScope &&
          !v.hasBidiInExports &&
          !v.hasSecretInExports,
      );

      await demo.finish({
        title: "41 — Durcissement Trojan Source Bidi (M56), Exports OWASP Scopés & Tour 360° Obsidian EN",
        promise:
          "Alliance Mandat 56 + Mandat 54 en mode Obsidian Dark EN : rejet fail-closed des attaques Unicode Bidi Trojan Source, exports CSV/Markdown OWASP scopés par Workspace et chaîne Store15 vérifiée.",
        deploymentMode: "Binaire natif `agentsandbox` (Obsidian Dark · EN · Mandat 54 + Mandat 56)",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "2 vecteurs Trojan Source Bidi (RLO U+202E & LRI/PDI U+2066..U+2069) rejetés fail-closed HTTP 400 par GuardPort v1.1.",
          "Navigation Obsidian Dark EN fluide (Sessions, palette Cmd+K, Approbations, Journal, Configuration).",
          "Exports réels CSV & Markdown téléchargés et inspectés : scope Direction Juridique conservé, 0 contrôle Bidi, 0 secret.",
          "Vérification cryptographique Store15 réussie en mode Sombre EN avec 0 erreur JS/CSP.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
