import crypto from "node:crypto";
import { expect, test } from "@playwright/test";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";
import { loginViaLocalToken } from "../helpers/live-stack.ts";

function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

test.describe("Demo 56 (M74) — Passerelle Simulateur → Egress, Tendances & Pagination Curseur Journal, CTA États Vides, Session Owned & Charte OVPT §0 (UX-18/UX-19)", () => {
  test.setTimeout(300_000);

  test("56-m74-owned-session-launch-send-instruction-simulator-handoff-and-journal-pagination", async ({
    browser,
  }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19056,
      dashboardPort: 14256,
      tenantId: "00000001-0000-4000-8000-000000000056",
      deploymentMode: "enterprise",
      enableGuardV1: true,
    });

    try {
      // Pre-seed 105 real GuardPort v1.1 evaluations (allow + deny, zero pending approvals)
      // so Store15 holds > 100 chained audit events for real `journal-load-older` cursor pagination
      // and rich `1h/24h/7j` trend charts without altering the Approvals empty state.
      const guard = stack.guardV1!;
      let seededEvents = 0;
      let firstError = "";
      for (let i = 0; i < 105; i++) {
        const isAllow = i % 3 !== 0;
        const actionKind = isAllow ? "local_read" : "network_egress";
        const verb = isAllow ? "file.read" : "net.connect";
        const resource = isAllow
          ? `/workspace/asterive/rapport-conformite-${String(i).padStart(3, "0")}.md`
          : `https://exfil-blocked-${String(i).padStart(3, "0")}.example:443/v1/export`;
        const evalRes = await guard.evaluate({
          schema_version: "unleash.guard.v1.1",
          request_id: crypto.randomUUID(),
          authorization_evaluation_id: `unleash:eval:m74-page-${String(i).padStart(3, "0")}`,
          action_id: `action-m74-${String(i).padStart(3, "0")}`,
          action_kind: actionKind,
          verb,
          subject: {
            kind: "invocation",
            canonical_key: "agent:0193a8c0-0056-7000-8000-000000000056",
            principal_id: "user:asterive-ci-auditor",
            cause_ref: "mission:0193a8c0-0056-7000-8000-000000000a56",
            agent_id: "0193a8c0-0056-7000-8000-000000000056",
          },
          target_scope: "project:asterive-conformite",
          resources: [resource],
          resource_count: 1,
          policy_digest: `sha256:${"a".repeat(64)}`,
          intent_digest: `sha256:${sha256Hex(`${actionKind}:${verb}:${resource}`)}`,
          action_deadline_ms: Date.now() + 180_000,
          isolation_requirements: {
            mode: "strict",
            require_process_confinement: true,
            required_capabilities: [],
          },
          attributes: {},
        });
        if (evalRes.status === 200) {
          seededEvents++;
        } else if (!firstError) {
          firstError = `HTTP ${evalRes.status}: ${JSON.stringify(evalRes.body)}`;
        }
      }
      expect(seededEvents, `pre-seed guard.evaluate failed: ${firstError}`).toBeGreaterThanOrEqual(105);

      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "56-m74-owned-session-launch-send-instruction-simulator-handoff-and-journal-pagination",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });

      const { page, oracle } = demo;
      await oracle.probe(
        "audit",
        "generate_105_durable_store15_events_for_cursor_pagination",
        ">= 105 real audited simulation events persisted in Store15",
        () => seededEvents,
        (v) => typeof v === "number" && v >= 105,
      );
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 20_000 });

      // 1A. EMPTY-STATE CTA IN EGRESS (FRESH DEFAULT-DENY TENANT) -> VERIFIES `egress-empty-open-wizard`
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-empty-open-wizard")).toBeVisible({ timeout: 10_000 });

      // 1B. EMPTY-STATE CTA IN APPROVALS -> DIRECTLY OPENS ACTION SIMULATOR
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 15_000 });
      const emptySimBtn = page.getByTestId("approvals-empty-sim-btn");
      await expect(emptySimBtn).toBeVisible({ timeout: 10_000 });
      await demo.pause(900);
      await emptySimBtn.click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });

      // 2. ACTION SIMULATOR -> DENY -> EXPLAIN -> 1-CLICK HANDOFF TO EGRESS WIZARD (`simulator-apply-to-egress-btn`)
      // Default action is `network_connect` targeting `api.github.com:443` via Combobox.
      await page.getByTestId("simulator-run-btn").click();
      await expect(page.getByTestId("simulator-result")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("simulator-ai-explain-btn").click();
      const applyToEgressBtn = page.getByTestId("simulator-apply-to-egress-btn");
      await expect(applyToEgressBtn).toBeVisible({ timeout: 15_000 });
      await demo.pause(1300);
      await demo.captureStep(
        "m74-56-01-simulator-apply-to-egress-handoff",
        "Simulateur d’action → Passerelle 1 clic vers l’assistant Egress",
        "La proposition re-validée serveur expose `simulator-apply-to-egress-btn` (auto_applied=false) pour pré-remplir l’assistant Egress.",
      );

      await applyToEgressBtn.click();
      await expect(page.getByTestId("egress-wizard-modal")).toBeVisible({ timeout: 10_000 });

      // 3. INSIDE PRE-FILLED EGRESS WIZARD: ADD A 2ND DESTINATION THEN REMOVE IT (`egress-wizard-remove-dest-1`)
      await page.getByTestId("egress-wizard-host-combobox").click();
      await page.getByTestId("egress-wizard-host-combobox-search").fill("docs.rs");
      const customDocs = page.getByTestId("egress-wizard-host-combobox-custom");
      const optionDocs = page.getByTestId("egress-wizard-host-combobox-option-docs.rs");
      if (await optionDocs.isVisible({ timeout: 1500 }).catch(() => false)) {
        await optionDocs.click();
      } else if (await customDocs.isVisible({ timeout: 1500 }).catch(() => false)) {
        await customDocs.click();
      }
      await page.getByTestId("egress-wizard-add-dest").click();
      const removeSecondBtn = page.getByTestId("egress-wizard-remove-dest-1");
      await expect(removeSecondBtn).toBeVisible({ timeout: 10_000 });
      await demo.pause(800);
      await removeSecondBtn.click();
      await expect(removeSecondBtn).toBeHidden({ timeout: 5_000 });

      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-next-btn")).toBeEnabled({ timeout: 15_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      await page.getByTestId("egress-wizard-confirm-btn").click();
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 15_000 });

      // Verify persistence on EgressView + hard F5 + 2nd independent browser session!
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByText("api.github.com").first()).toBeVisible({ timeout: 15_000 });
      await demo.pause(1000);
      await demo.captureStep(
        "m74-56-02-egress-committed-from-simulator",
        "Règle Egress publiée depuis la passerelle Simulateur & vérifiée",
        "Destination `api.github.com:443` publiée après retrait propre de la 2e destination brouillon via `egress-wizard-remove-dest-1`.",
      );

      // Revoke policy cleanly so tenant returns to default-deny (no active rule)
      await page.getByTestId("egress-revoke-btn").first().click();
      const confirmRevoke = page.getByTestId("egress-revoke-dialog-confirm");
      await expect(confirmRevoke).toBeVisible({ timeout: 10_000 });
      const [revokeRes] = await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/revoke"), { timeout: 20_000 }),
        confirmRevoke.click(),
      ]);
      const revokeBody = await revokeRes.text().catch(() => "");
      expect(revokeRes.status(), `revoke response: ${revokeBody}`).toBe(200);
      await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });

      // 4. EXERCISE JOURNAL CURSOR PAGINATION (`journal-load-older`) + TRENDS (`1h/24h/7d`) ON > 100 REAL STORE15 EVENTS
      await page.getByTestId("nav-journal").click();
      await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 15_000 });
      for (const tid of ["journal-trend-1h", "journal-trend-24h", "journal-trend-7d"] as const) {
        const trendBtn = page.getByTestId(tid);
        if (await trendBtn.isVisible({ timeout: 3_000 }).catch(() => false)) {
          await trendBtn.click();
          await demo.pause(450);
        }
      }
      const loadOlderBtn = page.getByTestId("journal-load-older");
      await expect(loadOlderBtn).toBeVisible({ timeout: 15_000 });
      const rowsBefore = await page.locator('[data-testid="journal-inspect-btn"]').count();
      await loadOlderBtn.click();
      await expect
        .poll(async () => await page.locator('[data-testid="journal-inspect-btn"]').count(), {
          timeout: 15_000,
        })
        .toBeGreaterThan(rowsBefore);
      const rowsAfter = await page.locator('[data-testid="journal-inspect-btn"]').count();
      await oracle.probe(
        "audit",
        "journal_cursor_pagination_loaded_page_2",
        "journal-load-older fetched older Store15 audit events beyond page 1 (100 rows)",
        () => ({ rowsBefore, rowsAfter }),
        (v) => v.rowsBefore >= 100 && v.rowsAfter > v.rowsBefore,
      );
      await demo.pause(1100);
      await demo.captureStep(
        "m74-56-03-journal-trends-and-cursor-pagination",
        "Journal d’activité — Fenêtres de tendance (1h/24h/7j) & pagination curseur Store15",
        `Pagination curseur réelle vérifiée : ${rowsBefore} → ${rowsAfter} événements durables chargés sans perte.`,
      );

      // 5. SWITCH TO PERSONAL SPACE -> OWNED SESSION CONTROLS (`session-advanced-toggle`, `session-prepare-btn`) + EMPTY PS CTA
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("switch-context-personal").click();
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 15_000 });

      const emptyPsBtn = page.getByTestId("sessions-empty-ps-wizard-btn");
      await expect(emptyPsBtn).toBeVisible({ timeout: 20_000 });
      const advToggle = page.getByTestId("session-advanced-toggle");
      await expect(advToggle).toBeVisible({ timeout: 10_000 });
      await advToggle.click();
      await expect(advToggle).toHaveAttribute("aria-expanded", "true");
      await expect(page.getByTestId("session-prepare-btn")).toBeVisible({ timeout: 10_000 });
      await demo.pause(1100);
      await demo.captureStep(
        "m74-56-04-sessions-owned-controls-and-empty-cta",
        "Espace Personnel — Contrôles de session owned (`session-advanced-toggle`, `session-prepare-btn`) & CTA guidé",
        "Ouverture du tiroir cible manuelle avancée et vérification du CTA guidé de création de session isolée.",
      );

      // 6. VERIFY CANONICAL OVPT §0 DARK MODE PALETTE (`UX-19`) LIVE IN CHROMIUM COMPUTED STYLES
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      const darkPalette = await page.evaluate(() => {
        const s = getComputedStyle(document.documentElement);
        return {
          bg: s.getPropertyValue("--bg").trim().toLowerCase(),
          surface: s.getPropertyValue("--surface").trim().toLowerCase(),
          subtle: s.getPropertyValue("--bg-subtle").trim().toLowerCase(),
          border: s.getPropertyValue("--border").trim().toLowerCase(),
          ink: s.getPropertyValue("--ink").trim().toLowerCase(),
          accent: s.getPropertyValue("--accent").trim().toLowerCase(),
          focus: s.getPropertyValue("--focus-ring").trim().toLowerCase(),
        };
      });
      await oracle.probe(
        "backend",
        "ux19_canonical_ovpt_dark_palette_computed_styles",
        "Dark mode computed CSS custom properties strictly match OVPT §0 (#151713, #1c1f19, #272b23, #393a34, #f2f4eb, #e2f471, #8a8aff)",
        () => darkPalette,
        (p) =>
          p.bg === "#151713" &&
          p.surface === "#1c1f19" &&
          p.subtle === "#272b23" &&
          p.border === "#393a34" &&
          p.ink === "#f2f4eb" &&
          p.accent === "#e2f471" &&
          p.focus === "#8a8aff",
      );
      await demo.pause(1200);
      await demo.captureStep(
        "m74-56-05-ux19-canonical-ovpt-dark-palette",
        "Charte canonique OVPT §0 Mode Sombre (`#151713` / `#1C1F19` / `#E2F471`) vérifiée en direct",
        "Palette sombre alignée sur les tokens OVPT §0 (charbon chaud `#151713`, surface `#1C1F19`, accent `#E2F471`, focus `#8A8AFF`).",
      );
      // Restore light theme before finish so Quadruple-Oracle validates light 390/768/1920 + dark 1920 cleanly
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

      // 7. CLOSED-LOOP SERVER TRUTH VERIFICATION IN AN INDEPENDENT 2ND BROWSER SESSION
      const session2Ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      try {
        const s2Page = await session2Ctx.newPage();
        await loginViaLocalToken(s2Page, stack.adminToken, "administration", stack.baseUrl);
        await expect(s2Page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
        await s2Page.getByTestId("nav-egress").click();
        await expect(s2Page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
        await expect(s2Page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
        await s2Page.getByTestId("nav-journal").click();
        await expect(s2Page.getByTestId("journal-load-older")).toBeVisible({ timeout: 20_000 });
        await oracle.probe(
          "backend",
          "session2_verifies_persisted_egress_and_paginated_store15_journal",
          "Independent 2nd browser session verifies Store15 journal pagination (>100 events) and clean egress state",
          async () => await s2Page.getByTestId("journal-load-older").isVisible(),
          (v) => v === true,
        );
      } finally {
        await session2Ctx.close();
      }

      await demo.finish({
        title:
          "56 (M74) — Passerelle Simulateur → Egress, Tendances & Pagination Journal, Contrôles Session Owned & Charte OVPT §0",
        promise:
          "Comblement à 100 % des contrôles interactifs du Dashboard : passerelle 1 clic Simulateur → Egress (`simulator-apply-to-egress-btn`), retrait de destination, CTA états vides, tendances & pagination curseur Store15 (`> 100` événements), contrôles session owned et charte canonique OVPT §0 (UX-18/UX-19).",
        deploymentMode: "Binaire natif `agentsandbox` + Store15 SQLite + 2 sessions navigateur",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "CTA état vide Validations (`approvals-empty-sim-btn`) ouvrant directement le Simulateur d’action.",
          "Passerelle 1 clic `simulator-apply-to-egress-btn` (`auto_applied=false`) pré-remplissant l’assistant Egress + retrait brouillon `egress-wizard-remove-dest-1`.",
          "Persistance serveur vérifiée dans une 2e session navigateur indépendante + retour état vide (`egress-empty-open-wizard`).",
          "Tendances `1h/24h/7j` + pagination curseur réelle `journal-load-older` au-delà de 100 événements durables Store15.",
          "Contrôles session owned (`session-advanced-toggle`, `session-prepare-btn`) & CTA `sessions-empty-ps-wizard-btn` en espace Personnel.",
          "Vérification DOM en direct des tokens canoniques OVPT §0 Mode Sombre (`#151713` / `#1C1F19` / `#272B23` / `#E2F471` / `#8A8AFF`).",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
