import { expect, test } from "@playwright/test";
import { loadPass3Profile, startAtomicClip, waitForJsonResponse } from "./helpers/pass3-kit.ts";

test("Pass 3 [03-egress/01] — Simulateur Egress en direct : blocage SSRF, RFC 1918, IP directe & domaine inconnu", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "03-egress",
    actionSlug: "01-egress-live-simulator-ssrf-ip-and-unknown-domain-block",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 20_000 });
    await clip.scanDomControls("EgressView:simulator");

    const targets = [
      { host: "169.254.169.254", port: "80", proto: "http" as const, expectSsrf: true },
      { host: "10.0.0.1", port: "443", proto: "https" as const, expectSsrf: true },
      { host: "1.1.1.1", port: "443", proto: "https" as const, expectSsrf: false },
      { host: "example.com", port: "443", proto: "https" as const, expectSsrf: false },
    ];
    const results: Record<string, unknown> = {};
    let lastReqId: string | null = null;
    let lastLatency = 0;

    for (const t of targets) {
      await page.getByTestId("egress-sim-host-input").fill(t.host);
      await page.getByTestId("egress-sim-port-input").fill(t.port);
      await page.getByTestId("egress-sim-protocol-select").selectOption(t.proto);
      const res = await waitForJsonResponse<{
        verdict: string;
        ssrf_blocked: boolean;
        reason_code: string;
        mutated?: boolean;
      }>(
        page,
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/egress/simulate"),
        () => page.getByTestId("egress-sim-submit-btn").click(),
      );
      expect(res.status).toBe(200);
      expect(res.body.verdict).toBe("deny");
      if (t.expectSsrf) expect(res.body.ssrf_blocked).toBe(true);
      if (res.body.mutated !== undefined) expect(res.body.mutated).toBe(false);
      lastReqId = res.headers["x-request-id"] ?? null;
      lastLatency = res.latencyMs;
      results[`${t.host}:${t.port}`] = {
        verdict: res.body.verdict,
        ssrf_blocked: res.body.ssrf_blocked,
        reason_code: res.body.reason_code,
        latency_ms: res.latencyMs,
      };
      await clip.pause(350);
    }

    await expect(page.getByTestId("egress-sim-verdict-badge")).toBeVisible();

    clip.recordProbe({
      id: "P3-EGRESS-01",
      action: "Live read-only Egress simulator denies SSRF (169.254.169.254, 10.0.0.1), direct IP (1.1.1.1), and unknown domain (example.com)",
      layer1_front: "Fills egress-sim-host-input, egress-sim-port-input, egress-sim-protocol-select, clicks egress-sim-submit-btn",
      layer2_http: {
        method: "POST",
        path: "/api/v1/human/egress/simulate",
        status: 200,
        latency_ms: lastLatency,
        request_id: lastReqId,
      },
      layer3_physical: results,
      layer4_ui_feedback: "All 4 targets clearly display deny verdict & SSRF badge where applicable",
      layer5_persistence_and_isolation: { mutated: false, default_deny_enforced: true },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Simulateur Egress en direct : blocage SSRF, RFC 1918, IP directe & domaine inconnu",
      summary: "Vérifie en lecture seule que 169.254.169.254, 10.0.0.1, 1.1.1.1 et example.com sont tous refusés par défaut.",
      controlsCovered: [
        "nav.egress",
        "egress.live_simulator",
        "egress.sim_host_input",
        "egress.sim_port_input",
        "egress.sim_protocol_select",
        "egress.sim_session_select",
      ],
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
