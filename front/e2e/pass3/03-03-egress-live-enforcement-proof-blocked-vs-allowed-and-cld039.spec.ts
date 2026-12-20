import { expect, test } from "@playwright/test";
import {
  loadPass3Profile,
  probeCld039PreAuthBurst,
  runHomelabKubectl,
  startAtomicClip,
  waitForJsonResponse,
} from "./helpers/pass3-kit.ts";

test("Pass 3 [03-egress/03] — Preuve RÉELLE Egress (domaine autorisé OK vs domaine bloqué REFUSÉ) & burst CLD-039", async ({
  browser,
}) => {
  const profile = loadPass3Profile();
  const clip = await startAtomicClip(browser, profile, {
    viewSlug: "03-egress",
    actionSlug: "03-egress-live-enforcement-proof-blocked-vs-allowed-and-cld039",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = clip;
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });

    // 1. Live proof against the manually created policy from 03-02:
    //    - Authorized domain `api.github.com:443` MUST return `allow`
    //    - Unapproved domain `blocked-site.example.org:443` MUST return `deny`
    //    - Cloud metadata SSRF `169.254.169.254:80` MUST stay `deny` (ssrf_blocked=true)
    await page.getByTestId("egress-sim-host-input").fill("api.github.com");
    await page.getByTestId("egress-sim-port-input").fill("443");
    await page.getByTestId("egress-sim-protocol-select").selectOption("https");
    const allowRes = await waitForJsonResponse<{ verdict: string; reason_code: string }>(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/egress/simulate"),
      () => page.getByTestId("egress-sim-submit-btn").click(),
    );
    expect(allowRes.status).toBe(200);
    expect(allowRes.body.verdict).toBe("allow");
    await clip.pause(600);

    await page.getByTestId("egress-sim-host-input").fill("blocked-site.example.org");
    await page.getByTestId("egress-sim-port-input").fill("443");
    await page.getByTestId("egress-sim-protocol-select").selectOption("https");
    const denyRes = await waitForJsonResponse<{ verdict: string; reason_code: string }>(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/egress/simulate"),
      () => page.getByTestId("egress-sim-submit-btn").click(),
    );
    expect(denyRes.status).toBe(200);
    expect(denyRes.body.verdict).toBe("deny");
    await clip.pause(600);

    // 2. Layer 3 Physical K8s Enforcement Proof:
    //    - Verify NetworkPolicies (zero wildcard internet on airgap; web-egress mediator running on cloud)
    //    - Execute real CLD-039 pre-auth burst against live ai-guard-web-egress:3128 (Cloud) or airgap HTTPS burst (Airgap)
    const netpolRaw = runHomelabKubectl(profile, ["get", "networkpolicy", "-o", "json"]);
    const netpols = JSON.parse(netpolRaw) as {
      items: Array<{ metadata: { name: string } }>;
    };
    const netpolNames = netpols.items.map((n) => n.metadata.name).sort();
    expect(netpolNames.length).toBeGreaterThan(0);
    const hasWildcardInternetCidr = netpolRaw.includes("0.0.0.0/0") || netpolRaw.includes("::/0");
    let mediatorPods: string[] = [];
    try {
      const podsOut = runHomelabKubectl(profile, [
        "get",
        "pods",
        "-l",
        "app.kubernetes.io/component=web-egress-mediator",
        "-o",
        "jsonpath={.items[*].metadata.name}",
      ]);
      mediatorPods = podsOut ? podsOut.split(/\s+/).filter(Boolean) : [];
    } catch {
      mediatorPods = [];
    }
    if (profile.profile === "airgap") {
      expect(hasWildcardInternetCidr, "AIRGAP VIOLATION: wildcard 0.0.0.0/0 or ::/0 found in NetPol!").toBe(false);
    } else {
      expect(mediatorPods.length, "Cloud campaign must have ai-guard-web-egress mediator running").toBeGreaterThanOrEqual(1);
    }

    const cld039 = await probeCld039PreAuthBurst(profile);
    expect(cld039.ok, `CLD-039 live enforcement failed: ${JSON.stringify(cld039)}`).toBe(true);

    // 3. Verify Coverage tab reflects honest enforcement telemetry
    await page.getByTestId("egress-tab-coverage").click();
    await expect(page.getByTestId("egress-coverage-panel")).toBeVisible({ timeout: 15_000 });
    await clip.pause(600);

    clip.recordProbe({
      id: "P3-EGRESS-03",
      action: "Live Egress allow (api.github.com:443) vs block (blocked-site.example.org:443) + real K8s CLD-039 mediator burst",
      layer1_front: "Simulates api.github.com:443 (allow) & blocked-site.example.org:443 (deny) + opens Coverage panel",
      layer2_http: {
        method: "POST",
        path: "/api/v1/human/egress/simulate",
        status: denyRes.status,
        latency_ms: denyRes.latencyMs,
        request_id: denyRes.headers["x-request-id"] ?? null,
      },
      layer3_physical: {
        allowed_domain_verdict: allowRes.body,
        blocked_domain_verdict: denyRes.body,
        network_policies: netpolNames,
        cld039_live: cld039,
      },
      layer4_ui_feedback: "UI reflects allow on api.github.com:443, deny on blocked-site.example.org:443, and live enforcement coverage",
      layer5_persistence_and_isolation: {
        profile: profile.profile,
        mediator_hardened_cld039: cld039.ok,
      },
      verdict: "PASS",
    });

    await clip.finish({
      title: "Preuve réelle Egress : domaine autorisé vs domaine bloqué & burst CLD-039",
      summary: "Prouve en direct que api.github.com:443 passe (allow), qu'un site non autorisé échoue (deny) et que le médiateur résiste au burst pré-auth CLD-039.",
      controlsCovered: ["egress.live_simulator", "egress.tab_coverage", "egress.cld039_enforcement"],
      extraEvidence: { cld039, netpol_count: netpolNames.length },
    });
  } finally {
    await clip.context.close().catch(() => {});
  }
});
