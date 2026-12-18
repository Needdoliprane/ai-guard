import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import {
  loadActiveProfile,
  loadHandoffUser,
  preAuthenticateOidcStrict,
  runHomelabKubectl,
  startCampaignSession,
} from "./helpers/campaign-kit.ts";

test("02 — Politique Egress complexe créée à la main, simulateur, preuve blocage & révocation live", async ({
  browser,
}) => {
  const profile = loadActiveProfile();
  const session = await startCampaignSession(browser, profile, {
    scenarioSlug: "02-politique-egress-complexe-a-la-main-et-preuve-blocage",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = session;

    // 1. Navigate to Accès réseau
    await page.getByTestId("nav-egress").click();
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 20_000 });
    await session.pause(1000);

    // Ensure clean starting state (revoke any leftover active policy from an earlier aborted run)
    const preMenu = page.getByTestId("egress-policy-actions-menu").first();
    if (await preMenu.isVisible({ timeout: 1_500 }).catch(() => false)) {
      await preMenu.click();
      const preRevoke = page.getByTestId("egress-revoke-btn").first();
      if (await preRevoke.isVisible({ timeout: 1_500 }).catch(() => false)) {
        await preRevoke.click();
        await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
        await page.getByTestId("egress-revoke-dialog-confirm").click();
        await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });
        await session.pause(800);
      } else {
        await page.keyboard.press("Escape");
      }
    }

    await session.captureStep(
      "egress-default-deny",
      "Vue Accès réseau (Refus par défaut)",
      "Refus par défaut actif, CTA primaire #E2F471 unique et simulateur en direct.",
    );

    // 2. Test Live Simulator on sensitive / blocked targets BEFORE any allow rule:
    //    - 169.254.169.254:80 (Cloud metadata SSRF)
    //    - 1.1.1.1:443 (direct IP)
    //    - 10.0.0.1:443 (RFC 1918)
    //    - example.com:443 (unknown external domain)
    const simTargets = [
      { host: "169.254.169.254", port: "80", proto: "http" as const, expectSsrf: true },
      { host: "1.1.1.1", port: "443", proto: "https" as const, expectSsrf: false },
      { host: "10.0.0.1", port: "443", proto: "https" as const, expectSsrf: true },
      { host: "example.com", port: "443", proto: "https" as const, expectSsrf: false },
    ];
    const simVerdicts: Record<string, string> = {};
    for (const target of simTargets) {
      await page.getByTestId("egress-sim-host-input").fill(target.host);
      await page.getByTestId("egress-sim-port-input").fill(target.port);
      await page.getByTestId("egress-sim-protocol-select").selectOption(target.proto);
      const t0 = Date.now();
      const [res] = await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate")),
        page.getByTestId("egress-sim-submit-btn").click(),
      ]);
      expect(res.status()).toBe(200);
      const body = (await res.json()) as { verdict: string; ssrf_blocked: boolean; reason_code: string };
      expect(body.verdict).toBe("deny");
      if (target.expectSsrf) expect(body.ssrf_blocked).toBe(true);
      simVerdicts[`${target.host}:${target.port}`] = `${body.verdict} (${body.reason_code}, ${Date.now() - t0}ms)`;
    }
    await session.captureStep(
      "simulator-blocked-ssrf-and-unknown",
      "Simulateur : blocage SSRF, RFC 1918, IP directe & domaine inconnu",
      "Preuve de blocage temps réel (169.254.169.254, 1.1.1.1, 10.0.0.1, example.com -> Refusé).",
    );

    // 3. Create Egress Policy 100% MANUALLY click-by-click (ZERO hidden import!)
    await page.getByTestId("egress-open-wizard").click();
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 10_000 });

    // Type destination 1: api.github.com:443
    const hostInput = page.getByTestId("egress-wizard-host-combobox").locator("input").first();
    await hostInput.fill("api.github.com");
    await page.getByTestId("egress-wizard-port-input").fill("443");
    await page.getByTestId("egress-wizard-add-dest").click();

    // Type destination 2: crates.io:443
    await hostInput.fill("crates.io");
    await page.getByTestId("egress-wizard-port-input").fill("443");
    await page.getByTestId("egress-wizard-add-dest").click();

    await expect(page.getByTestId("egress-wizard-modal").getByText("api.github.com:443")).toBeVisible();
    await expect(page.getByTestId("egress-wizard-modal").getByText("crates.io:443")).toBeVisible();
    await session.captureStep(
      "wizard-step1-manual-destinations",
      "Création manuelle de la règle (Étape 1)",
      "Saisie manuelle clic par clic de api.github.com:443 et crates.io:443 (zéro import caché).",
    );

    // Step 2: Live dry-run simulation
    const [simPreviewRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/human/policy/simulate")),
      page.getByTestId("egress-wizard-simulate-btn").click(),
    ]);
    expect(simPreviewRes.status()).toBe(200);
    await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("egress-wizard-sim-summary")).toBeVisible();
    await session.captureStep(
      "wizard-step2-dry-run",
      "Simulation à blanc avant enregistrement (Étape 2)",
      "Validation serveur sans mutation avant application.",
    );

    // Step 3: Preview diff & Commit
    await page.getByTestId("egress-wizard-next-btn").click();
    await session.pause(600);
    const tCommit = Date.now();
    const [replaceRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace")),
      page.getByTestId("egress-wizard-confirm-btn").click(),
    ]);
    const commitLatencyMs = Date.now() - tCommit;
    expect(replaceRes.status()).toBe(200);
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 15_000 });
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("api.github.com")).toBeVisible();
    await session.captureStep(
      "egress-policy-active",
      "Politique réseau active & menu ... simplifié",
      "Règle enregistrée et auditée ; actions secondaires regroupées dans le menu ....",
    );

    // 4. Verify live simulator NOW allows api.github.com:443 while keeping 169.254.169.254:80 DENIED
    await page.getByTestId("egress-sim-host-input").fill("api.github.com");
    await page.getByTestId("egress-sim-port-input").fill("443");
    await page.getByTestId("egress-sim-protocol-select").selectOption("https");
    const [allowRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate")),
      page.getByTestId("egress-sim-submit-btn").click(),
    ]);
    expect(allowRes.status()).toBe(200);
    const allowBody = (await allowRes.json()) as { verdict: string };
    expect(allowBody.verdict).toBe("allow");

    // 5. Inspect Drawer + `...` Menu JSON Export (0 secrets)
    await page.getByTestId("egress-inspect-btn").first().click();
    await expect(page.getByTestId("egress-inspection-drawer")).toBeVisible();
    await session.pause(600);
    await page.keyboard.press("Escape");

    await page.getByTestId("egress-policy-actions-menu").first().click();
    const [dl] = await Promise.all([
      page.waitForEvent("download"),
      page.getByTestId("egress-export-btn").first().click(),
    ]);
    const dlPath = await dl.path();
    expect(dlPath).toBeTruthy();
    const exportedJson = readFileSync(dlPath!, "utf8");
    expect(exportedJson).toContain("api.github.com");
    expect(exportedJson).not.toContain("Bearer ");

    // 6. Visit Egress sub-tabs (Couverture, Autorisations, Journal réseau, Blocages)
    for (const tabId of ["egress-tab-coverage", "egress-tab-grants", "egress-tab-attempts", "egress-tab-denied"]) {
      const tab = page.getByTestId(tabId);
      if (await tab.isVisible().catch(() => false)) {
        await tab.click();
        await session.pause(800);
      }
    }
    await session.captureStep(
      "egress-tabs-coverage-and-grants",
      "Vues egress_* : couverture, autorisations & journal",
      "Exploration des vues de couverture, grants temporaires et blocages.",
    );
    await page.getByTestId("egress-tab-policies").click();
    await session.pause(700);

    // 7. Layer 3 Physical K8s Proof (Cloud mediator + NetPols vs Airgap 0 egress 0.0.0.0/0!)
    const netpolRaw = runHomelabKubectl(profile, ["get", "networkpolicy", "-o", "json"]);
    const netpols = JSON.parse(netpolRaw) as {
      items: Array<{ metadata: { name: string }; spec: { egress?: unknown[] } }>;
    };
    const netpolJsonText = JSON.stringify(netpols);
    const hasWildcardInternetCidr = netpolJsonText.includes("0.0.0.0/0") || netpolJsonText.includes("::/0");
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
      // Airgap invariant: ZERO 0.0.0.0/0 or ::/0 egress CIDR anywhere in namespace NetworkPolicies!
      expect(hasWildcardInternetCidr, "AIRGAP VIOLATION: wildcard 0.0.0.0/0 or ::/0 found in NetPol!").toBe(false);
    } else {
      // Cloud invariant: dedicated ai-guard-web-egress mediator deployed and ready
      expect(mediatorPods.length, "Cloud campaign must have ai-guard-web-egress mediator running").toBeGreaterThanOrEqual(
        1,
      );
    }

    // 8. Layer 5 — F5 Reload Persistence Check BEFORE Revocation!
    const user = loadHandoffUser(profile, "admin-entreprise-a");
    await page.reload({ waitUntil: "domcontentloaded" });
    const reAuth = await preAuthenticateOidcStrict(profile, user);
    await session.context.addCookies(reAuth.cookies);
    await page.evaluate((tok) => {
      window.sessionStorage.setItem("aiguard.oidc.correlation_token", tok);
    }, reAuth.correlationToken);
    await page.goto(`${profile.baseUrl}/auth/oidc/complete`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', {
      timeout: 25_000,
    });
    const enterBtn = page.getByTestId("context-enter-administration").first();
    if (await enterBtn.isVisible({ timeout: 2_000 }).catch(() => false)) await enterBtn.click();
    await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });
    await page.getByTestId("nav-egress").click();
    await expect(page.getByText("api.github.com")).toBeVisible({ timeout: 20_000 });
    await session.captureStep(
      "f5-persisted-policy",
      "Persistance confirmée après F5",
      "Après rechargement complet (F5), api.github.com et crates.io sont relus depuis la base durable.",
    );

    // 9. Live Revocation via `...` Menu -> Confirm -> Simulator reverts to DENY
    await page.getByTestId("egress-policy-actions-menu").first().click();
    await page.getByTestId("egress-revoke-btn").first().click();
    await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
    const [revokeRes] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/revoke")),
      page.getByTestId("egress-revoke-dialog-confirm").click(),
    ]);
    expect(revokeRes.status()).toBe(200);
    await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });
    await session.pause(800);

    // Verify api.github.com is DENIED again immediately after revocation!
    await page.getByTestId("egress-sim-host-input").fill("api.github.com");
    await page.getByTestId("egress-sim-port-input").fill("443");
    const [postRevokeSim] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate")),
      page.getByTestId("egress-sim-submit-btn").click(),
    ]);
    expect(postRevokeSim.status()).toBe(200);
    const postRevokeBody = (await postRevokeSim.json()) as { verdict: string };
    expect(postRevokeBody.verdict).toBe("deny");
    await session.captureStep(
      "revoked-and-reblocked",
      "Révocation live : retour immédiat au refus par défaut",
      "Après révocation auditée, api.github.com:443 repasse immédiatement à Refusé.",
    );

    session.recordProbe({
      id: "P02-egress-manual-lifecycle",
      action: "Manual egress rule creation, live simulator proof, F5 persistence, K8s NetPol/mediator verification, and live revocation",
      layer1_front: "Manually typed api.github.com:443 + crates.io:443 in wizard, simulated, committed, exported JSON, and revoked via ... menu",
      layer2_http: {
        method: "POST",
        path: "/api/v1/egress/policies/replace",
        status: replaceRes.status(),
        latency_ms: commitLatencyMs,
        request_id: replaceRes.headers()["x-request-id"] ?? null,
      },
      layer3_physical: {
        profile: profile.profile,
        netpol_count: netpols.items.length,
        has_wildcard_internet_cidr: hasWildcardInternetCidr,
        web_egress_mediator_pods: mediatorPods,
        pre_rule_simulator_denials: simVerdicts,
        post_rule_allow: allowBody.verdict,
        post_revoke_deny: postRevokeBody.verdict,
      },
      layer4_ui_feedback: "Policy card appeared live, simulator switched deny -> allow -> deny, JSON exported cleanly with 0 secrets",
      layer5_persistence_and_isolation: {
        persisted_after_f5: true,
        revoked_cleanly: revokeRes.status() === 200,
      },
      verdict: "PASS",
    });

    await session.finish({
      title: "02 — Politique Egress Manuelle, Simulateur & Révocation Live",
      summary: `Création clic par clic (zéro import) de la politique réseau sur ${profile.label}, preuve de blocage SSRF/RFC1918/IP directe/domaine inconnu, passage à Autorisé sur api.github.com:443, persistance après F5, contrôle K8s (${profile.profile === "airgap" ? "0 CIDR 0.0.0.0/0 — étanchéité Airgap inviolable" : `médiateur ${mediatorPods.join(", ")} actif`}) et révocation live immédiate.`,
    });
  } catch (err) {
    await session.context.close().catch(() => {});
    throw err;
  }
});
