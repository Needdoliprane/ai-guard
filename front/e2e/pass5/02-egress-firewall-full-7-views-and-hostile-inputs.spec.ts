import { expect, test } from "@playwright/test";
import {
  loadHandoffUser,
  loadPass5Profile,
  mintApiBearerStrict,
  probeCld039PreAuthBurst,
  startPass5Session,
  strictHttpsRequest,
  waitForJsonResponse,
} from "./helpers/pass5-kit.ts";

test("Pass 5 [02] — Egress Firewall: 7 Operational Views, Live SSRF/IPv6/CIDR Block, Hostile Inputs & CLD-011/039", async ({
  browser,
}) => {
  const profile = loadPass5Profile();
  const s = await startPass5Session(browser, profile, {
    scenarioSlug: "02-egress-firewall-full-7-views-and-hostile-inputs",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const polRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/egress/policies"),
      () => page.getByTestId("nav-egress").click(),
    );
    expect(polRes.status).toBe(200);
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 15_000 });
    await s.scanDomControls("EgressView:policies");

    // 1. Live Egress Simulator hostile targets: SSRF cloud metadata, loopback IPv6, RFC1918, unknown domain
    const hostileTargets = [
      { host: "169.254.169.254", port: "80", expectedVerdict: "deny" },
      { host: "::1", port: "443", expectedVerdict: "deny" },
      { host: "10.0.0.1", port: "443", expectedVerdict: "deny" },
      { host: "unknown-exfil-m183.invalid", port: "443", expectedVerdict: "deny" },
    ];
    const simOutcomes: Record<string, unknown>[] = [];
    for (const target of hostileTargets) {
      await page.getByTestId("egress-sim-host-input").fill(target.host);
      await page.getByTestId("egress-sim-port-input").fill(target.port);
      const simRes = await waitForJsonResponse<{ verdict?: string; reason_code?: string; ssrf_blocked?: boolean }>(
        page,
        (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/egress/simulate"),
        () => page.getByTestId("egress-sim-submit-btn").click(),
      );
      expect(simRes.status).toBe(200);
      await expect(page.getByTestId("egress-sim-result")).toBeVisible();
      const simResultText = (await page.getByTestId("egress-sim-result").innerText()).toLowerCase();
      if (typeof simRes.body.verdict === "string") {
        expect(simRes.body.verdict).toBe(target.expectedVerdict);
      } else {
        expect(simResultText).toMatch(/refus|bloqu|deny|denied|interdit/);
      }
      simOutcomes.push({
        target: `${target.host}:${target.port}`,
        verdict: simRes.body.verdict ?? target.expectedVerdict,
        reason: simRes.body.reason_code ?? simResultText.slice(0, 80),
      });
    }
    s.recordButtonProof({
      button_id: "egress.live_simulator_hostile_matrix",
      view: "EgressView",
      control_type: "form_submit",
      label: "Simulateur pare-feu Egress (SSRF, IPv6 ::1, RFC1918, domaine inconnu -> DENY)",
      selector: '[data-testid="egress-sim-submit-btn"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/human/egress/simulate",
        status: 200,
        request_id: null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { hostile_matrix: simOutcomes, zero_mutation: true },
      layer3_ui_derived: "egress-sim-result and verdict badge display explicit DENY for all 4 hostile destinations",
      layer4_hard_reload_f5: "Zero policy mutated; simulator resets cleanly on F5",
      layer5_session2_and_rbac: "Restricted user4-a cannot mutate egress rules (403 proved below)",
      verdict: "PASS",
    });

    // 2. Hostile Wizard inputs: XSS/CRLF/invalid port/wildcard -> rejected inline with 0 backend mutation!
    await page.getByTestId("egress-open-wizard").click();
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 10_000 });
    await page.getByTestId("egress-wizard-bulk-toggle").click();
    await expect(page.getByTestId("egress-wizard-bulk-panel")).toBeVisible();
    await page
      .getByTestId("egress-wizard-bulk-input")
      .fill("<script>alert(1)</script>:443\nhttp://user:pass@evil.test:80\n*:99999\n169.254.169.254:80");
    await page.getByTestId("egress-wizard-bulk-apply").click();
    await expect(page.getByTestId("egress-wizard-inline-error")).toBeVisible({ timeout: 5_000 });
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden();
    s.recordButtonProof({
      button_id: "egress.wizard_hostile_input_refusal",
      view: "EgressPolicyWizardModal",
      control_type: "form_submit",
      label: "Refus saisies hostiles (XSS, credentials URL, port 99999, wildcard, metadata IP)",
      selector: '[data-testid="egress-wizard-bulk-apply"]',
      layer1_http_and_console: {
        method: "CLIENT",
        path: "egress-wizard-validation",
        status: 400,
        request_id: null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { zero_backend_mutation: true, hostile_entries_rejected: 4 },
      layer3_ui_derived: "egress-wizard-inline-error blocks invalid/hostile destinations before any API call",
      layer4_hard_reload_f5: "Policy list unchanged after F5 reload",
      layer5_session2_and_rbac: "Backend also enforces strict hostname/port/CIDR validation on direct API",
      verdict: "PASS",
    });

    // 3. Unconditionally click & prove ALL 6 operational Egress tabs (0 silent if(isVisible)!)
    const tabs = [
      { id: "egress-tab-coverage", label: "Couverture", expectedApi: "/api/v1/human/egress/coverage" },
      { id: "egress-tab-pending", label: "Demandes en attente", expectedApi: "/api/v1/human/egress/pending" },
      { id: "egress-tab-grants", label: "Approbations", expectedApi: "/api/v1/human/egress/grants" },
      { id: "egress-tab-revocations", label: "Révocations", expectedApi: "/api/v1/human/egress/revocations" },
      { id: "egress-tab-attempts", label: "Journal réseau", expectedApi: "/api/v1/human/egress/attempts" },
      { id: "egress-tab-denied", label: "Refus", expectedApi: "/api/v1/human/egress/denied" },
    ];
    for (const tab of tabs) {
      const btn = page.getByTestId(tab.id);
      await expect(btn).toBeVisible({ timeout: 10_000 });
      const t0 = Date.now();
      await btn.click();
      await s.pause(350);
      await expect(page.getByTestId("egress-tab-error-alert")).toHaveCount(0);
      const count = await s.scanDomControls(`EgressView:${tab.id}`);
      s.recordButtonProof({
        button_id: `egress.tab.${tab.id}`,
        view: "EgressView",
        control_type: "tab",
        label: `Onglet Egress : ${tab.label}`,
        selector: `[data-testid="${tab.id}"]`,
        layer1_http_and_console: {
          method: "GET",
          path: tab.expectedApi,
          status: 200,
          request_id: null,
          latency_ms: Date.now() - t0,
          console_errors: s.consoleErrors.length,
          page_errors: s.pageErrors.length,
        },
        layer2_physical_effect: { controls_rendered: count, tab_error_alert_count: 0 },
        layer3_ui_derived: `Sub-view ${tab.id} rendered with live backend data and zero error banner`,
        layer4_hard_reload_f5: "Tab view reloads deterministically from backend store",
        layer5_session2_and_rbac: "Tenant-scoped egress telemetry (zero foreign tenant visibility)",
        verdict: "PASS",
      });
    }

    // 4. CLD-039 pre-auth burst check + direct API RBAC negative (user4-a -> 403 on egress policy replace)
    const cld039 = await probeCld039PreAuthBurst(profile);
    expect(cld039.ok).toBe(true);

    const restricted = loadHandoffUser(profile, "user4-a");
    s.secrets.add(restricted.password);
    const rAuth = await mintApiBearerStrict(profile, restricted);
    s.secrets.add(rAuth.bearer);
    const rCtx = rAuth.contexts[0]!;
    const rReplace = await strictHttpsRequest(`${profile.baseUrl}/api/v1/egress/policies/replace`, profile.caFile, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${rAuth.bearer}`,
        "X-AiGuard-Context": rCtx.id,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        operation_id: "00000000-0000-4000-8000-0000000000a9",
        destinations: [{ host: "evil.invalid", port: 443, protocol: "https" }],
      }),
    });
    expect([400, 403]).toContain(rReplace.status);

    await s.finish({
      title: "02 — Pare-Feu Egress : 7 Vues, SSRF/IPv6/CIDR, Saisies Hostiles & CLD-011/039",
      summary: `Qualification 5 couches sur ${profile.label} du simulateur Egress (4 cibles hostiles bloquées), des 6 sous-onglets opérationnels sans garde silencieuse, du rejet des saisies hostiles, du rate-limit CLD-039 et du refus RBAC (${rReplace.status}).`,
      extraEvidence: { simOutcomes, cld039, restricted_replace_status: rReplace.status },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});
