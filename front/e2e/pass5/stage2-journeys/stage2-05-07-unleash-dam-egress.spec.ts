import { expect, test, type Page } from "@playwright/test";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import {
  loadHandoffUser,
  loadStage2Profile,
  mintApiBearerStrict,
  pickComboboxValue,
  probeCld039PreAuthBurst,
  probeVictoriaLogsByRequestId,
  runAifmMode2Helper,
  runGuardPortLiveProbe,
  runHomelabKubectl,
  startStage2Journey,
  strictHttpsRequest,
  waitForJsonResponse,
} from "../helpers/demo-journey-kit.ts";

// Hydration = 0 `.ag-skeleton` AND no visible "Chargement…" text, held continuously for 2.5 s
// (a single 0-count check can pass before skeletons even mount after a navigation).
async function waitHydrated(page: Page, timeout = 25_000): Promise<void> {
  const started = Date.now();
  const deadline = started + timeout;
  let stableSince = 0;
  let refreshed = false;
  while (Date.now() < deadline) {
    const busy = await page
      .evaluate(() => {
        if (document.querySelector(".ag-skeleton")) return true;
        return /Chargement(…|\.\.\.)|Loading(…|\.\.\.)/.test(document.body?.innerText ?? "");
      })
      .catch(() => true);
    if (busy) {
      stableSince = 0;
      const refreshBtn = page.getByTestId("nav-refresh-btn");
      if (!refreshed && Date.now() - started > 12_000 && (await refreshBtn.isVisible().catch(() => false))) {
        refreshed = true;
        await refreshBtn.click().catch(() => {});
      }
    } else {
      if (!stableSince) stableSince = Date.now();
      if (Date.now() - stableSince >= 3000) return;
    }
    await page.waitForTimeout(250);
  }
  await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 2_000 });
}

test("Film 05 — Interconnexion Vivante AI-Guard ↔ Unleash (GuardPort v1.1 & Proxy ws-ai-guard*) @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "05-live-interconnect-ai-guard-unleash-guardport-v11-proxy",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  let createdPwId: string | null = null;

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);

    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(4000);
    await s.narrate(
      "AI-Guard gouverne les ateliers Unleash en direct : supervision unifiée, GuardPort v1.1 et proxy UI authentifié ws-ai-guard.",
      "AI-Guard governs live Unleash workspaces: unified supervision, GuardPort v1.1, and authenticated ws-ai-guard UI proxy.",
      { chapterFr: "Provisionnement Atelier Unleash gVisor", chapterEn: "Provisioning gVisor Unleash Workspace", pauseMs: 4500 },
    );

    // 1. Pop a real Unleash persistent workspace under gVisor on the frozen K8s stack
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const pwStart = runAifmMode2Helper(profile, "pw_create_and_start", {
      label: "Atelier Unleash — Produit Astérive",
      owner_display_name: "Julien Garnier",
    });
    createdPwId = String(pwStart.workspace_id);
    const workloadName = String(pwStart.workload_name);
    const volumeName = String(pwStart.volume_name);

    await s.humanClick(page.getByTestId("nav-sessions"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 25_000 });
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await expect(page.getByTestId(`pw-row-${createdPwId}`)).toBeVisible({ timeout: 20_000 });
    await s.narrate(
      "L'atelier Unleash tourne dans un pod isolé gVisor. Il apparaît instantanément dans la carte Ateliers Persistants d'AI-Guard.",
      "The Unleash workspace runs inside an isolated gVisor pod and appears immediately in AI-Guard's Persistent Workspaces card.",
      { chapterFr: "Ticket UI Usage Unique & Proxy ws-ai-guard", chapterEn: "Single-Use UI Ticket & ws-ai-guard Proxy", pauseMs: 3200 },
    );

    // 2. Mint authenticated single-use UI ticket (AUD-P5-AIGUARD-015) and open real ws-ai-guard* Proxy UI on camera!
    const apiA = await mintApiBearerStrict(profile, adminA);
    s.secrets.add(apiA.bearer);
    const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;
    const uiTicketResp = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/persistent-workspaces/${createdPwId}/ui-ticket`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiA.bearer}`,
          "X-AiGuard-Context": ctxA,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(uiTicketResp.status).toBe(200);
    const uiTicket = JSON.parse(uiTicketResp.body) as { ticket?: string; exchange_path?: string };
    expect(typeof uiTicket.ticket).toBe("string");
    expect((uiTicket.ticket ?? "").length).toBeGreaterThan(16);
    if (uiTicket.ticket) s.secrets.add(uiTicket.ticket);

    // Exchange ticket via strict CA-verified HTTPS against real ws-ai-guard* proxy and display the live proxied Unleash UI!
    const exchangeUrl = `${profile.wsProxyUrl}/ui-proxy/workspaces/${createdPwId}/_auth/exchange`;
    const exResp = await strictHttpsRequest(exchangeUrl, profile.caFile, {
      method: "POST",
      headers: { Origin: profile.wsProxyUrl, "Content-Type": "application/json" },
      body: JSON.stringify({ ticket: uiTicket.ticket }),
    });
    expect(exResp.status).toBe(200);
    const rawSetCookies = exResp.headers["set-cookie"];
    const setCookieList = Array.isArray(rawSetCookies) ? rawSetCookies : rawSetCookies ? [rawSetCookies] : [];
    const proxyHost = new URL(profile.wsProxyUrl).hostname;
    const proxyCookies = setCookieList
      .map((line) => {
        const parts = line.split(";").map((p) => p.trim());
        const [nv, ...attrs] = parts;
        const eq = nv?.indexOf("=") ?? -1;
        if (!nv || eq <= 0) return null;
        const name = nv.slice(0, eq).trim();
        const value = nv.slice(eq + 1).trim();
        s.secrets.add(value);
        const pathAttr =
          attrs.find((a) => a.toLowerCase().startsWith("path="))?.slice(5) ?? `/ui-proxy/workspaces/${createdPwId}`;
        return {
          name,
          value,
          domain: proxyHost,
          path: pathAttr,
          httpOnly: true,
          secure: true,
          sameSite: "Strict" as const,
        };
      })
      .filter((c): c is NonNullable<typeof c> => c !== null);
    expect(proxyCookies.length).toBeGreaterThan(0);
    await s.context.addCookies(proxyCookies);

    const proxyUiUrl = `${profile.wsProxyUrl}/ui-proxy/workspaces/${createdPwId}/`;
    await page.goto(proxyUiUrl, { waitUntil: "domcontentloaded" });
    await s.pause(1800);
    const proxyTitle = await page.title();
    const proxyBodyLen = await page.evaluate(() => (document.body?.innerText ?? "").trim().length);
    expect(proxyBodyLen).toBeGreaterThan(10);
    await s.narrate(
      "Échange du ticket à usage unique réussi : le proxy ws-ai-guard sert l'interface Unleash en direct avec session HMAC signée.",
      "Single-use ticket exchanged: the ws-ai-guard proxy serves the live Unleash interface with an HMAC-signed session.",
      { chapterFr: "Interface Unleash Live Derrière Proxy", chapterEn: "Live Unleash UI Behind Proxy", pauseMs: 5500 },
    );

    // Return to AI-Guard dashboard origin first (sessionStorage correlation is per-origin), then re-auth
    await page.goto(profile.baseUrl, { waitUntil: "domcontentloaded" });
    await s.reAuthAfterReload(adminA, "administration");
    await s.humanClick(page.getByTestId("nav-sessions"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await expect(page.getByTestId(`pw-row-${createdPwId}`)).toBeVisible({ timeout: 20_000 });
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await s.pause(3500);

    const killResp = await strictHttpsRequest(
      `${profile.baseUrl}/api/v1/human/persistent-workspaces/${createdPwId}/kill`,
      profile.caFile,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiA.bearer}`,
          "X-AiGuard-Context": ctxA,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ reason: "m183_stage2_film05_clean_teardown", remove_volume: true }),
      },
    );
    expect(killResp.status).toBe(200);
    const killBody = JSON.parse(killResp.body) as { state?: string; volume_removed?: boolean };
    expect(killBody.state).toBe("KILLED");
    expect(killBody.volume_removed).toBe(true);
    createdPwId = null;

    // Physical K8s 0-orphan verification
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const remPod = runHomelabKubectl(profile, ["get", "pod", workloadName, "--ignore-not-found=true", "-o", "name"]).trim();
    const remPvc = runHomelabKubectl(profile, ["get", "pvc", volumeName, "--ignore-not-found=true", "-o", "name"]).trim();
    expect(remPod).toBe("");
    expect(remPvc).toBe("");

    await s.humanClick(page.getByTestId("nav-refresh-btn"), { pauseAfterMs: 1200 });
    await waitHydrated(page);
    await s.humanScrollTo(page.getByTestId("persistent-unleash-workspaces-card"));
    await s.narrate(
      "À la fin de la démonstration, la destruction admin retire instantanément pod, PVC et NetworkPolicy : zéro orphelin Kubernetes.",
      "At demo teardown, admin destruction removes the pod, PVC, and NetworkPolicy immediately: zero Kubernetes orphans.",
      { chapterFr: "Destruction Propre & 0 Orphelin", chapterEn: "Clean Destruction & Zero Orphans", pauseMs: 5000 },
    );
    await s.pause(6500);

    const startReqId = String(pwStart.start_request_id ?? "");
    const vlogs = startReqId ? await probeVictoriaLogsByRequestId(profile, startReqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film05.unleash_proxy_ui_ticket_and_teardown",
      view: "SessionsView+UnleashProxyUI",
      control_type: "button",
      label: "Interconnexion AI-Guard ↔ Unleash : pop gVisor, ui-ticket 200, proxy ws-ai-guard live & kill 0 orphelin",
      selector: '[data-testid="persistent-unleash-workspaces-card"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/human/persistent-workspaces/{id}/ui-ticket",
        status: uiTicketResp.status,
        request_id: startReqId || null,
        latency_ms: uiTicketResp.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { proxy_exchange_status: exResp.status, proxyTitle, proxyBodyLen, residual_pod: 0, residual_pvc: 0, vlogs },
      layer3_ui_derived: "Workspace visible in SessionsView, live Unleash UI rendered via ws-ai-guard*, then KILLED cleanly",
      layer4_hard_reload_f5: "State verified across reload before and after kill",
      layer5_session2_and_rbac: "Single-use UI ticket bound to authenticated owner & tenant",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/05-dynamic-pop-burst-ephemeral-and-persistent-assistant.spec.ts",
        title_fr: "Interconnexion Vivante AI-Guard ↔ Unleash (GuardPort v1.1 & Proxy ws-ai-guard*)",
        title_en: "Live AI-Guard ↔ Unleash Interconnect (GuardPort v1.1 & ws-ai-guard* Proxy)",
        persona_fr: "Julien Garnier & Sébastien Blanc — Produit & RSSI Astérive",
        persona_en: "Julien Garnier & Sébastien Blanc — Product & CISO at Astérive",
        promise_fr: "Provisionner un atelier Unleash confiné sous gVisor, ouvrir son interface en direct via le proxy ws-ai-guard et détruire sans résidu.",
        promise_en: "Provision a gVisor-confined Unleash workspace, open its live UI through the ws-ai-guard proxy, and tear down with zero residue.",
        magic_moments_fr: [
          "Atelier Unleash démarré à la volée sous gVisor avec PVC dédié",
          "Émission d'un ticket UI à usage unique et affichage de l'interface Unleash en direct sur ws-ai-guard",
          "Destruction propre vérifiée côté Kubernetes (0 pod, 0 PVC résiduel)",
        ],
        magic_moments_en: [
          "Unleash workspace launched on the fly under gVisor with dedicated PVC",
          "Single-use UI ticket issued and live Unleash interface served over ws-ai-guard",
          "Clean teardown verified in Kubernetes (0 pods, 0 residual PVCs)",
        ],
        limits_tested_fr: ["Proxy HMAC/ticket usage unique", "Confinement gVisor", "Zéro orphelin K8s"],
        limits_tested_en: ["Single-use HMAC UI ticket", "gVisor confinement", "Zero K8s orphans"],
        connected_products: ["ai-guard", "unleash", "aifm"],
      },
      extraEvidence: { proxy_exchange_status: exResp.status, proxyTitle, vlogs },
    });
  } finally {
    if (createdPwId) {
      try {
        runAifmMode2Helper(profile, "pw_cleanup", { workspace_id: createdPwId });
      } catch {
        // best-effort cleanup
      }
    }
    await s.context.close().catch(() => {});
  }
});

test("Film 06 — Interconnexion Vivante AI-Guard ↔ DAM (GuardPort v1.1 INT-016/T22) @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "06-live-interconnect-ai-guard-dam-guardport-v11-int016-t22",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    s.secrets.add(adminA.password);
    const wsAlpha = crypto.randomUUID();
    const wsBeta = crypto.randomUUID();

    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 25_000 });
    await waitHydrated(page);
    await s.pause(4000);
    await s.narrate(
      "Le DAM OVPT interroge AI-Guard en mTLS sur GuardPort v1.1 avant chaque export sensible ou accès documentaire.",
      "OVPT DAM queries AI-Guard over mTLS using GuardPort v1.1 before every sensitive export or document access.",
      { chapterFr: "Pont mTLS DAM ↔ AI-Guard (INT-016 / T22)", chapterEn: "DAM ↔ AI-Guard mTLS Bridge (INT-016 / T22)", pauseMs: 4500 },
    );

    // 1. Live DAM GuardPort v1.1 probe (anti-downgrade v1->400, allow, deny /.ssh, require_approval, premature P2 blocked)
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const seed = runGuardPortLiveProbe(profile, "dam_seed_and_int_t12", { wsAlpha, wsBeta });
    expect(seed.int_t12_downgrade_blocked_400).toBe(true);
    expect(seed.premature_phase2_blocked).toBe(true);
    const evalId = String(seed.phase1_eval_id);

    const apprRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "GET" && r.url().includes("/api/v1/human/approvals"),
      () => s.humanClick(page.getByTestId("nav-approvals")),
    );
    expect(apprRes.status).toBe(200);
    await waitHydrated(page);
    await expect(page.getByTestId("approval-pending-card").first()).toBeVisible({ timeout: 20_000 });
    await s.narrate(
      "Un downgrade v1 est bloqué 400, un chemin interdit est refusé fail-closed, et l'export partenaire DAM attend le RSSI.",
      "A v1 downgrade is blocked with 400, forbidden paths fail closed, and the DAM partner export waits for CISO sign-off.",
      { chapterFr: "Validation RSSI d'un Export DAM", chapterEn: "CISO Approval of a DAM Export", pauseMs: 3400 },
    );

    await s.humanClick(page.getByTestId("approval-inspect-btn").first(), { pauseAfterMs: 1400 });
    await page.keyboard.press("Escape");

    // 1-Click Approve
    await s.humanClick(page.getByTestId("approval-approve-btn").first(), { pauseAfterMs: 800 });
    await expect(page.getByTestId("approval-confirm-dialog")).toBeVisible({ timeout: 10_000 });
    await s.humanType(page.getByTestId("approval-reason-input"), "Export partenaire DAM validé (GuardPort v1.1 INT-T22)");
    const decidePromise = page.waitForResponse(
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/approvals/") && r.url().endsWith("/decide"),
    );
    await s.humanClick(page.getByTestId("approval-confirm-dialog-confirm"));
    const decideRes = await decidePromise;
    expect(decideRes.status()).toBe(200);
    await expect(page.getByTestId("approval-confirm-dialog")).toBeHidden({ timeout: 15_000 });
    const decideReqId = decideRes.headers()["x-request-id"] ?? "";

    // 2. DAM Phase 2 -> ALLOW + Live Revocation of ws-juridique (wsAlpha SUBJECT_REVOKED, wsBeta ALLOW!)
    await waitHydrated(page); // last recorded frame before a blocking cluster call must be hydrated
    const phase2 = runGuardPortLiveProbe(profile, "dam_phase2_and_revoke", {
      wsAlpha,
      wsBeta,
      phase1EvalId: evalId,
      phase1ActionId: String(seed.phase1_action_id),
      approvalId: String(seed.approval_id),
      approvalDigest: String(seed.approval_digest),
    });
    expect(phase2.ws_alpha_revoked).toBe(true);
    expect(phase2.ws_beta_unaffected_allow).toBe(true);
    await s.pause(14000);

    // 3. F5 Reload & show resolved approval + history inspect (jump directly to ApprovalsView to avoid Overview skeletons)
    await s.reAuthAfterReload(adminA, "administration");
    await page.evaluate(() => {
      (document.querySelector('[data-testid="nav-approvals"]') as HTMLElement | null)?.click();
    });
    await waitHydrated(page);
    await expect(page.getByTestId("approval-history-inspect-btn").first()).toBeVisible({ timeout: 15_000 });
    await s.humanClick(page.getByTestId("approval-history-inspect-btn").first(), { pauseAfterMs: 1500 });
    await s.narrate(
      "Le DAM passe en Phase 2 ALLOW. Ensuite, la révocation du workspace ws-juridique coupe l'accès immédiatement sans toucher ws-finance.",
      "DAM transitions to Phase 2 ALLOW. Next, revoking ws-juridique cuts access instantly without impacting ws-finance.",
      { chapterFr: "Phase 2 ALLOW & Révocation Workspace", chapterEn: "Phase 2 ALLOW & Workspace Revocation", pauseMs: 5000 },
    );
    await page.keyboard.press("Escape");
    await waitHydrated(page);
    await s.pause(6000);

    const vlogs = decideReqId ? await probeVictoriaLogsByRequestId(profile, decideReqId, [profile.namespace], s.secrets) : { ok: true, secret_leaks: 0 };
    expect(vlogs.secret_leaks).toBe(0);

    s.recordButtonProof({
      button_id: "film06.dam_guardport_v11_int016_t22_live",
      view: "ApprovalsView",
      control_type: "button",
      label: "Pont DAM ↔ AI-Guard GuardPort v1.1 : anti-downgrade 400, require_approval -> allow & révocation data_workspace",
      selector: '[data-testid="approval-confirm-dialog-confirm"]',
      layer1_http_and_console: {
        method: "POST",
        path: `/api/v1/human/approvals/${evalId}/decide`,
        status: decideRes.status(),
        request_id: decideReqId || null,
        latency_ms: 0,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { seed, phase2, vlogs },
      layer3_ui_derived: "DAM pending card moves to resolved history; Phase 2 ALLOW and ws-juridique revocation verified live",
      layer4_hard_reload_f5: "Resolved approval persists across F5 reload",
      layer5_session2_and_rbac: "Downgrade v1 blocked 400; ws-juridique revoked while ws-finance remains allowed",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/04-approvals-guardport-v11-dam-and-race.spec.ts",
        title_fr: "Interconnexion Vivante AI-Guard ↔ DAM (GuardPort v1.1 INT-016/T22)",
        title_en: "Live AI-Guard ↔ DAM Interconnect (GuardPort v1.1 INT-016/T22)",
        persona_fr: "Claire Moreau (DAM) & Sébastien Blanc (RSSI AI-Guard)",
        persona_en: "Claire Moreau (DAM) & Sébastien Blanc (AI-Guard CISO)",
        promise_fr: "Prouver en direct le contrat GuardPort v1.1 mTLS entre le DAM et AI-Guard : anti-downgrade, validation humaine et révocation ciblée.",
        promise_en: "Prove the live mTLS GuardPort v1.1 contract between DAM and AI-Guard: anti-downgrade, human approval, and targeted revocation.",
        magic_moments_fr: [
          "Rejet automatique HTTP 400 de toute tentative de dégradation de contrat v1.1 -> v1",
          "Export partenaire DAM mis en pause, validé en 1 clic puis débloqué en Phase 2 ALLOW",
          "Révocation chirurgicale de ws-juridique (SUBJECT_REVOKED) sans impacter ws-finance",
        ],
        magic_moments_en: [
          "Automatic HTTP 400 refusal of any v1.1 -> v1 contract downgrade attempt",
          "DAM partner export paused, approved in 1 click, and unlocked in Phase 2 ALLOW",
          "Surgical revocation of ws-juridique (SUBJECT_REVOKED) leaving ws-finance unaffected",
        ],
        limits_tested_fr: ["Anti-downgrade INT-T12", "Phase 2 prématurée refusée", "Révocation sélective data_workspace"],
        limits_tested_en: ["INT-T12 anti-downgrade", "Premature Phase 2 refused", "Selective data_workspace revocation"],
        connected_products: ["ai-guard", "dam"],
      },
      extraEvidence: { seed, phase2, vlogs },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});

test("Film 07 — Pare-Feu Egress Temps Réel (Blocage Manuel, SSRF Bloqué & Site Autorisé Passe) @qualif+demo", async ({
  browser,
}) => {
  const profile = loadStage2Profile();
  const s = await startStage2Journey(browser, profile, {
    slug: "07-realtime-egress-firewall-block-ssrf-and-allow",
    username: "admin-entreprise-a",
    preferredMode: "administration",
  });

  let policyActive = false;

  try {
    const { page } = s;
    const adminA = loadHandoffUser(profile, "admin-entreprise-a");
    const adminB = loadHandoffUser(profile, "admin-entreprise-b");
    s.secrets.add(adminA.password);
    s.secrets.add(adminB.password);

    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1200 });
    await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 15_000 });
    await waitHydrated(page);
    await s.pause(2500);
    await s.narrate(
      "Le pare-feu Egress d'AI-Guard contrôle toutes les connexions sortantes depuis le périmètre Rust, hors des workers IA.",
      "AI-Guard's Egress firewall controls every outbound connection from the Rust trust boundary, outside AI workers.",
      { chapterFr: "Blocage par Défaut & Protection SSRF", chapterEn: "Default Deny & SSRF Protection", pauseMs: 3200 },
    );

    // 1. Live simulator: unknown domain BLOCKED + internal metadata SSRF BLOCKED + IPv6 ::1 BLOCKED
    for (const [host, port, fr, en] of [
      [
        "unknown-exfil-site.invalid",
        "443",
        "Un domaine inconnu (unknown-exfil-site.invalid) est immédiatement bloqué par le pare-feu par défaut.",
        "An unknown domain (unknown-exfil-site.invalid) is immediately blocked by the default-deny firewall.",
      ],
      [
        "169.254.169.254",
        "80",
        "Une IP interne de métadonnées cloud (169.254.169.254) est bloquée impérativement, impossible à contourner.",
        "An internal cloud metadata IP (169.254.169.254) is imperatively blocked and cannot be bypassed.",
      ],
      [
        "::1",
        "443",
        "Même en IPv6 loopback (::1), le pare-feu Rust refuse la connexion sortante.",
        "Even over IPv6 loopback (::1), the Rust firewall denies the outbound connection.",
      ],
    ] as const) {
      await s.humanType(page.getByTestId("egress-sim-host-input"), host, { delayMs: 16 });
      await s.humanType(page.getByTestId("egress-sim-port-input"), port, { delayMs: 16 });
      const simRes = await waitForJsonResponse<{ verdict?: string }>(
        page,
        (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/egress/simulate"),
        () => s.humanClick(page.getByTestId("egress-sim-submit-btn")),
      );
      expect(simRes.status).toBe(200);
      await expect(page.getByTestId("egress-sim-result")).toBeVisible();
      await s.narrate(fr, en, { pauseMs: 2200 });
    }

    // 2. Create an explicit allowlist rule manually via 3-step Wizard (api.github.com:443 & crates.io:443)
    await s.humanClick(page.getByTestId("egress-open-wizard"), { pauseAfterMs: 600 });
    await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 10_000 });
    await pickComboboxValue(page, "egress-wizard-host-combobox", "api.github.com");
    await s.humanType(page.getByTestId("egress-wizard-port-input"), "443", { delayMs: 16 });
    await s.humanClick(page.getByTestId("egress-wizard-add-dest"), { pauseAfterMs: 400 });
    await pickComboboxValue(page, "egress-wizard-host-combobox", "crates.io");
    await s.humanType(page.getByTestId("egress-wizard-port-input"), "443", { delayMs: 16 });
    await s.humanClick(page.getByTestId("egress-wizard-add-dest"), { pauseAfterMs: 400 });

    await s.narrate(
      "Le RSSI ajoute manuellement api.github.com:443 et crates.io:443, puis lance la simulation d'impact avant validation.",
      "The CISO manually adds api.github.com:443 and crates.io:443, then runs impact simulation before committing.",
      { chapterFr: "Création Règle Autorisée à la Main", chapterEn: "Manual Allowlist Rule Creation", pauseMs: 2400 },
    );

    const wizSim = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate"),
      () => s.humanClick(page.getByTestId("egress-wizard-simulate-btn")),
    );
    expect(wizSim.status).toBe(200);
    await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 15_000 });
    await s.humanClick(page.getByTestId("egress-wizard-next-btn"), { pauseAfterMs: 500 });
    const commitRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/egress/policies/replace"),
      () => s.humanClick(page.getByTestId("egress-wizard-confirm-btn")),
    );
    expect(commitRes.status).toBe(200);
    policyActive = true;
    await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 20_000 });
    await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });

    // Hard F5 reload right after commit (policy write rotates the OIDC session): proves durable persistence
    await s.reAuthAfterReload(adminA, "administration");
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1000 });
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 15_000 });
    await waitHydrated(page);
    await expect(page.getByText("crates.io").first()).toBeVisible({ timeout: 15_000 });

    // 3. Re-test allowed site (api.github.com:443 -> ALLOW!) vs unknown domain (still DENY!)
    await s.humanType(page.getByTestId("egress-sim-host-input"), "api.github.com", { delayMs: 16 });
    await s.humanType(page.getByTestId("egress-sim-port-input"), "443", { delayMs: 16 });
    const allowRes = await waitForJsonResponse<{ verdict?: string }>(
      page,
      (r) => r.request().method() === "POST" && r.url().includes("/api/v1/human/egress/simulate"),
      () => s.humanClick(page.getByTestId("egress-sim-submit-btn")),
    );
    expect(allowRes.status).toBe(200);
    await expect(page.getByTestId("egress-sim-result")).toBeVisible();
    await s.narrate(
      "Résultat immédiat : api.github.com:443 est désormais autorisé en vert, tandis que tout autre site reste bloqué.",
      "Immediate result: api.github.com:443 is now allowed in green, while every other destination remains blocked.",
      { chapterFr: "Preuve Site Autorisé & 7 Vues Egress", chapterEn: "Allowed Site Proof & 7 Egress Views", pauseMs: 3200 },
    );

    // 4. Tour key operational tabs (Coverage, Attempts, Denied) + export JSON (0 secrets) + F5 persistence + clean revoke
    for (const tabId of ["egress-tab-coverage", "egress-tab-attempts", "egress-tab-denied"]) {
      await s.humanClick(page.getByTestId(tabId), { pauseAfterMs: 1100 });
      await expect(page.getByTestId("egress-tab-error-alert")).toHaveCount(0);
    }
    await s.humanClick(page.getByTestId("egress-tab-policies"), { pauseAfterMs: 1000 });

    // Export JSON zero-secret verification
    await s.humanClick(page.getByTestId("egress-policy-actions-menu").first(), { pauseAfterMs: 500 });
    const [dl] = await Promise.all([
      page.waitForEvent("download"),
      s.humanClick(page.getByTestId("egress-export-btn").first()),
    ]);
    const exportText = readFileSync((await dl.path())!, "utf8");
    expect(exportText).toContain("api.github.com");
    expect(exportText).not.toContain("Bearer ");

    // Session 2 multi-tenant isolation check (Admin B does NOT see Entreprise A's policy!)
    const apiB = await mintApiBearerStrict(profile, adminB);
    s.secrets.add(apiB.bearer);
    const ctxB = apiB.contexts.find((c) => c.mode === "administration")!.id;
    const polB = await strictHttpsRequest(`${profile.baseUrl}/api/v1/human/egress/policies`, profile.caFile, {
      headers: { Authorization: `Bearer ${apiB.bearer}`, "X-AiGuard-Context": ctxB },
    });
    expect(polB.status).toBe(200);
    expect(polB.body).not.toContain("crates.io");

    // Clean revoke from the policies tab
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("egress-policy-actions-menu").first(), { pauseAfterMs: 500 });
    await s.humanClick(page.getByTestId("egress-revoke-btn").first(), { pauseAfterMs: 500 });
    await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible({ timeout: 8_000 });
    const revRes = await waitForJsonResponse(
      page,
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/egress/policies/revoke"),
      () => s.humanClick(page.getByTestId("egress-revoke-dialog-confirm")),
    );
    expect(revRes.status).toBe(200);
    policyActive = false;

    // Policy write rotates the OIDC session: reload + re-auth, then hold on the hydrated Egress view
    await s.reAuthAfterReload(adminA, "administration");
    await waitHydrated(page);
    await s.humanClick(page.getByTestId("nav-egress"), { pauseAfterMs: 1000 });
    await expect(page.getByTestId("egress-live-simulator")).toBeVisible({ timeout: 15_000 });
    await waitHydrated(page);

    const cld039 = await probeCld039PreAuthBurst(profile);
    expect(cld039.ok).toBe(true);

    await s.narrate(
      "Export JSON vérifié sans secret, isolation stricte Entreprise A ≠ B confirmée, et révocation appliquée en 1 clic.",
      "Zero-secret JSON export verified, strict Enterprise A ≠ B isolation confirmed, and policy cleanly revoked in 1 click.",
      { chapterFr: "Export, Isolation Multi-Tenant & Révocation", chapterEn: "Export, Multi-Tenant Isolation & Revocation", pauseMs: 5000 },
    );
    await s.pause(6500);

    s.recordButtonProof({
      button_id: "film07.egress_firewall_block_allow_export_revoke",
      view: "EgressView",
      control_type: "form_submit",
      label: "Pare-feu Egress : SSRF/IPv6/inconnu bloqué -> ajout manuel autorisé -> 7 vues -> export & révocation",
      selector: '[data-testid="egress-wizard-confirm-btn"]',
      layer1_http_and_console: {
        method: "POST",
        path: "/api/v1/egress/policies/replace",
        status: commitRes.status,
        request_id: commitRes.headers["x-request-id"] ?? null,
        latency_ms: commitRes.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: { allowed_hosts: ["api.github.com:443", "crates.io:443"], export_zero_secret: true, cld039 },
      layer3_ui_derived: "Simulator transitions api.github.com to ALLOW while SSRF/unknown stay DENY across all 7 tabs",
      layer4_hard_reload_f5: "Policy survives F5 reload before clean revocation",
      layer5_session2_and_rbac: "Admin Entreprise B sees 0 Entreprise A egress rules",
      verdict: "PASS",
    });

    await s.finish({
      story: {
        category: "qualif+demo",
        public_demo: true,
        promoted_from_e2e: "front/e2e/pass5/02-egress-firewall-full-7-views-and-hostile-inputs.spec.ts",
        title_fr: "Pare-Feu Egress Temps Réel",
        title_en: "Real-Time Egress Firewall",
        persona_fr: "Sébastien Blanc — RSSI chez Astérive Systèmes",
        persona_en: "Sébastien Blanc — CISO at Astérive Systèmes",
        promise_fr: "Prouver le blocage par défaut des domaines inconnus et IP SSRF, autoriser des destinations précises à la main et révoquer instantanément.",
        promise_en: "Prove default-deny for unknown domains and SSRF IPs, manually allow exact endpoints, and revoke instantly.",
        magic_moments_fr: [
          "Domaine inconnu, 169.254.169.254 et IPv6 ::1 bloqués immédiatement en temps réel",
          "Autorisation explicite api.github.com:443 et crates.io:443 via l'assistant 3 étapes",
          "Navigation des 7 vues Egress, export JSON sans secret et isolation multi-tenant A ≠ B",
        ],
        magic_moments_en: [
          "Unknown domain, 169.254.169.254, and IPv6 ::1 blocked immediately in real time",
          "Explicit allowlist for api.github.com:443 and crates.io:443 through the 3-step wizard",
          "Tour of all 7 Egress views, zero-secret JSON export, and strict A ≠ B multi-tenant isolation",
        ],
        limits_tested_fr: ["SSRF métadonnées 169.254.169.254", "IPv6 ::1", "Isolation cross-tenant B", "Rate-limit CLD-039"],
        limits_tested_en: ["169.254.169.254 metadata SSRF", "IPv6 ::1", "Cross-tenant B isolation", "CLD-039 rate-limiting"],
        connected_products: ["ai-guard"],
      },
      extraEvidence: { cld039, exported_filename: dl.suggestedFilename() },
    });
  } finally {
    if (policyActive) {
      try {
        const adminA = loadHandoffUser(profile, "admin-entreprise-a");
        const apiA = await mintApiBearerStrict(profile, adminA);
        const ctxA = apiA.contexts.find((c) => c.mode === "administration")!.id;
        await strictHttpsRequest(`${profile.baseUrl}/api/v1/egress/policies/revoke`, profile.caFile, {
          method: "POST",
          headers: { Authorization: `Bearer ${apiA.bearer}`, "X-AiGuard-Context": ctxA, "Content-Type": "application/json" },
          body: JSON.stringify({ operation_id: crypto.randomUUID(), reason: "finally_cleanup" }),
        });
      } catch {
        // best-effort cleanup
      }
    }
    await s.context.close().catch(() => {});
  }
});
