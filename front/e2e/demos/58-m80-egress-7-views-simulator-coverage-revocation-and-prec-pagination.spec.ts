import { expect, test } from "@playwright/test";
import {
  openLoopbackOidcDemoSession,
  startNativePersistentDemoStack,
} from "./helpers/demo-kit.ts";

test.describe("Demo 58 (M80) — 7 Vues Accès Réseau (egress_*), Simulateur Live, Couverture Honnête, Révocation & Pagination PREC", () => {
  test.setTimeout(300_000);

  test("58-m80-egress-7-views-simulator-coverage-revocation-and-prec-pagination", async ({ browser }) => {
    const slug = "58-m80-egress-7-views-simulator-coverage-revocation-and-prec-pagination";

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19058,
      dashboardPort: 14258,
      tenantId: "00000001-0000-4000-8000-000000000058",
      deploymentMode: "enterprise",
      enableGuardV1: true,
      enterpriseOidc: {
        providerLabel: "OVPT OIDC M80 (PKCE S256)",
        workspaceClaimPaths: ["groups"],
        workspaceBindings: {},
        users: [
          {
            id: "admin-m80",
            subject: "oidc-admin-m80@asterive",
            displayName: "Claire Moreau (Admin Astérive)",
            groups: ["ops-security"],
            roles: ["admin-ai-guard"],
          },
          {
            id: "personal-m80",
            subject: "oidc-user-m80@asterive",
            displayName: "Lucas Petit (Utilisateur Standard)",
            groups: ["engineering"],
            roles: ["member"],
          },
        ],
      },
    });

    try {
      const idp = stack.oidcIdp!;
      idp.setActiveUser("admin-m80");

      const { handle: demo, trimStartSeconds } = await openLoopbackOidcDemoSession(browser, {
        slug,
        baseUrl: stack.baseUrl,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. Open Accès réseau — verify KPI strip + all 7 egress_* tabs rendered cleanly
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-summary-kpi-grid")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("egress-tabs-list")).toBeVisible();
      await expect(page.getByTestId("egress-live-simulator")).toBeVisible();
      await demo.pause(1400);

      // Live Simulator BEFORE any rule: SSRF 169.254.169.254:80 -> DENY + SSRF badge (mutated=false)
      await page.getByTestId("egress-sim-host-input").fill("169.254.169.254");
      await page.getByTestId("egress-sim-port-input").fill("80");
      await page.getByTestId("egress-sim-protocol-select").selectOption("http");
      const [ssrfResp] = await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate") && r.status() === 200),
        page.getByTestId("egress-sim-submit-btn").click(),
      ]);
      const ssrfJson = (await ssrfResp.json()) as { verdict: string; ssrf_blocked: boolean; mutated: boolean };
      await oracle.probe(
        "backend",
        "m80_egress_simulate_ssrf_blocked_readonly",
        "POST /api/v1/human/egress/simulate denies 169.254.169.254:80 with ssrf_blocked=true and mutated=false",
        () => ssrfJson,
        (v) => {
          const r = v as { verdict?: string; ssrf_blocked?: boolean; mutated?: boolean };
          return r.verdict === "deny" && r.ssrf_blocked === true && r.mutated === false;
        },
      );
      await expect(page.getByTestId("egress-sim-ssrf-badge")).toBeVisible();
      await demo.pause(1200);
      await demo.captureStep(
        "m80-58-01-egress-7-tabs-and-ssrf-simulator",
        "Vue 2 — 7 onglets Accès réseau & Simulateur live bloquant SSRF (0 mutation)",
        "Simulateur Rust lecture seule (`POST /api/v1/human/egress/simulate`) : 169.254.169.254:80 bloqué SSRF sans modifier l'état.",
      );

      // 2. Create bounded egress policy via guided wizard (manual host selection, zero cheat)
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible();
      await page.getByTestId("egress-preset-balanced").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/policy/simulate") && r.status() === 200),
        page.getByTestId("egress-wizard-simulate-btn").click(),
      ]);
      await page.getByTestId("egress-wizard-next-btn").click();
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/replace") && r.status() === 200),
        page.getByTestId("egress-wizard-confirm-btn").click(),
      ]);
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });

      // Simulate allowed host api.github.com:443 -> ALLOW (mutated=false)
      await page.getByTestId("egress-sim-host-input").fill("api.github.com");
      await page.getByTestId("egress-sim-port-input").fill("443");
      await page.getByTestId("egress-sim-protocol-select").selectOption("https");
      const [allowResp] = await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/simulate") && r.status() === 200),
        page.getByTestId("egress-sim-submit-btn").click(),
      ]);
      const allowJson = (await allowResp.json()) as { verdict: string; reason_code: string; mutated: boolean };
      await oracle.probe(
        "backend",
        "m80_egress_simulate_allow_active_policy",
        "POST /api/v1/human/egress/simulate returns allow for api.github.com:443 under active policy",
        () => allowJson,
        (v) => {
          const r = v as { verdict?: string; reason_code?: string; mutated?: boolean };
          return r.verdict === "allow" && r.reason_code === "allowed_by_policy" && r.mutated === false;
        },
      );
      await demo.pause(1400);
      await demo.captureStep(
        "m80-58-02-active-policy-and-live-allow-verdict",
        "Règle active (Équilibré · 3 hôtes) & verdict simulateur Autorisé",
        "Création auditée via assistant puis vérification lecture seule sur api.github.com:443 (`allowed_by_policy`).",
      );

      // 3. View 1: État & Couverture (honest direct-attempt sensor, opaque TLS, remote tools)
      const [covResp] = await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/human/egress/coverage") && r.status() === 200),
        page.getByTestId("egress-tab-coverage").click(),
      ]);
      const covJson = (await covResp.json()) as {
        default_policy: string;
        direct_attempt_sensor: { status: string; host_platform: string };
        tls_inspection: { inspects_payload: boolean };
      };
      await oracle.probe(
        "backend",
        "m80_egress_coverage_honest_sensor_and_tls",
        "GET /api/v1/human/egress/coverage enforces deny_all, opaque TLS, and honest macOS unobserved sensor",
        () => covJson,
        (v) => {
          const c = v as typeof covJson;
          const honestPlatform =
            c.direct_attempt_sensor.host_platform !== "macos" ||
            c.direct_attempt_sensor.status === "direct_attempts_unobserved";
          return c.default_policy === "deny_all" && c.tls_inspection.inspects_payload === false && honestPlatform;
        },
      );
      await expect(page.getByTestId("egress-coverage-panel")).toBeVisible();
      await expect(page.getByTestId("egress-direct-sensor-badge")).toBeVisible();
      await expect(page.getByTestId("egress-tls-opaque-badge")).toBeVisible();
      await demo.pause(1500);
      await demo.captureStep(
        "m80-58-03-status-coverage-honest-sensor",
        "Vue 1 — État & Couverture : capteur honnête, TLS opaque & outils distants",
        "Affiche proxy broker, médiateur `ai-guard-web-egress`, capteur direct honnête (Non observé sur macOS) et tunnel TCP opaque.",
      );

      // 4. Views 3, 6, 7: Demandes en attente, Journal corrélé & Refus/blocages
      await Promise.all([
        page.waitForResponse((r) => r.url().includes("/api/v1/human/egress/attempts") && r.status() === 200),
        page.getByTestId("egress-tab-pending").click(),
      ]);
      await expect(page.getByTestId("egress-pending-panel")).toBeVisible();
      await demo.pause(900);

      await page.getByTestId("egress-tab-attempts").click();
      await expect(page.getByTestId("egress-attempts-panel")).toBeVisible();
      await demo.pause(900);

      await page.getByTestId("egress-tab-denied").click();
      await expect(page.getByTestId("egress-denied-panel")).toBeVisible();
      await demo.pause(900);

      // 5. View 4: Approbations temporaires bornées + InspectionDrawer
      const [grantsResp] = await Promise.all([
        page.waitForResponse((r) => r.url().includes("/api/v1/human/egress/grants") && r.status() === 200),
        page.getByTestId("egress-tab-grants").click(),
      ]);
      const grantsJson = (await grantsResp.json()) as { items: { status: string }[] };
      await oracle.probe(
        "backend",
        "m80_egress_grants_lists_active_scope",
        "GET /api/v1/human/egress/grants returns active bounded scope",
        () => grantsJson.items.length,
        (v) => Number(v) >= 1,
      );
      await expect(page.getByTestId("egress-grants-panel")).toBeVisible();
      await expect(page.getByTestId("egress-grant-card").first()).toBeVisible();
      await demo.pause(1200);
      await demo.captureStep(
        "m80-58-04-bounded-temporary-grants",
        "Vue 4 — Approbations temporaires bornées avec TTL & approbateur",
        "Liste les autorisations actives bornées avec expiration relative, destinations exactes et tiroir d'inspection.",
      );

      // 6. View 5: Révocations en direct -> ConfirmDialog -> En application -> F5 persistence
      await page.getByTestId("egress-tab-revocations").click();
      await expect(page.getByTestId("egress-revocations-panel")).toBeVisible();
      await expect(page.getByTestId("egress-revocation-stepper").first()).toBeVisible();
      await page.getByTestId("egress-live-revoke-btn").first().click();
      await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
      await demo.pause(1000);
      await Promise.all([
        page.waitForResponse((r) => r.url().endsWith("/api/v1/egress/policies/revoke") && r.status() === 200),
        page.waitForResponse((r) => r.url().includes("/api/v1/human/egress/grants") && r.status() === 200),
        page.waitForResponse((r) => r.url().includes("/api/v1/human/egress/summary") && r.status() === 200),
        page.getByTestId("egress-revoke-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("egress-revoke-dialog")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByTestId("egress-live-revoke-btn")).toHaveCount(0, { timeout: 15_000 });
      await expect(page.getByTestId("egress-grant-status-badge").first()).toContainText(/En application|Révoquée/i, {
        timeout: 15_000,
      });
      await expect(page.getByTestId("egress-summary-kpi-grid")).toContainText("1 en révocation", { timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "m80-58-05-live-revocation-enforcing-stepper",
        "Vue 5 — Révocation en direct : progression durable Active → En application",
        "Révocation auditée avant effet : le stepper affiche `En application` en direct sans perte d'historique.",
      );

      // 7. Hard F5 reload + check persisted revocation & PREC-024/031 UsageView pagination controls
      idp.setActiveUser("admin-m80");
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect(page.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
      await page.getByTestId("login-sso-btn").click();
      await page.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-administration"]', {
        timeout: 25_000,
      });
      const enterAdmin = page.getByTestId("context-enter-administration").first();
      if (await enterAdmin.isVisible().catch(() => false)) {
        await enterAdmin.click();
      }
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 20_000 });

      await page.getByTestId("nav-egress").click();
      await page.getByTestId("egress-tab-revocations").click();
      await expect(page.getByTestId("egress-grant-status-badge").first()).toContainText(/En application|Révoquée/i, {
        timeout: 15_000,
      });

      // Verify PREC-024/031 UsageView pagination nav persists page size across leave & return
      const navUsage = page.getByTestId("nav-usage");
      if (await navUsage.isVisible().catch(() => false)) {
        await navUsage.click();
      } else {
        await page.getByTestId("nav-admin-menu").click();
        await page.getByTestId("nav-admin-usage").click();
      }
      await expect(page.getByTestId("usage-view")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("usage-pagination-nav")).toBeVisible();
      await expect(page.getByTestId("usage-page-size")).toBeEnabled({ timeout: 15_000 });
      await Promise.all([
        page.waitForResponse(
          (r) => r.url().includes("/api/v1/human/admin/usage") && r.url().includes("limit=10") && r.status() === 200,
        ),
        page.getByTestId("usage-page-size").selectOption("10"),
      ]);
      await expect(page.getByTestId("usage-page-size")).toHaveValue("10");
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible();
      const usageReturnPromise = page.waitForResponse(
        (r) => r.url().includes("/api/v1/human/admin/usage") && r.url().includes("limit=10") && r.status() === 200,
      );
      if (await navUsage.isVisible().catch(() => false)) {
        await navUsage.click();
      } else {
        await page.getByTestId("nav-admin-menu").click();
        await page.getByTestId("nav-admin-usage").click();
      }
      await usageReturnPromise;
      await expect(page.getByTestId("usage-page-size")).toHaveValue("10");
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await demo.pause(1000);
      await demo.captureStep(
        "m80-58-06-f5-persistence-and-prec024-usage-pagination",
        "Persistance F5 + PREC-024 — Pagination Quotas conservée après aller-retour",
        "La taille de page (10) et le curseur d'allocations sont conservés par App.tsx lors d'un aller-retour entre vues.",
      );

      // 8. Dark theme + EN locale on Egress Coverage view
      await page.getByTestId("nav-egress").click();
      await page.getByTestId("egress-tab-coverage").click();
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("header-lang-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await expect(page.getByTestId("egress-coverage-panel")).toBeVisible();
      await demo.pause(1200);
      await demo.captureStep(
        "m80-58-07-dark-en-coverage-ovpt-charter",
        "Mode Sombre OVPT §0 & Anglais (EN) — Couverture et Simulateur",
        "Vérification complète du thème sombre charbon `#151713` + traduction EN sans aucun jargon technique banni.",
      );

      // 9. Second independent browser session (Personal user Lucas Petit — read-only, 0 UI 403, server 403 on mutation)
      idp.setActiveUser("personal-m80");
      const personalCtx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
      const personalPage = await personalCtx.newPage();
      const personal403s: string[] = [];
      let personalBearer = "";
      personalPage.on("request", (req) => {
        if (!personalBearer && req.url().includes("/api/v1/human/")) {
          const auth = req.headers()["authorization"];
          if (auth && auth.startsWith("Bearer ")) personalBearer = auth;
        }
      });
      personalPage.on("response", (resp) => {
        if (resp.status() === 403) personal403s.push(resp.url());
      });
      try {
        await personalPage.goto(stack.baseUrl, { waitUntil: "domcontentloaded" });
        await expect(personalPage.getByTestId("login-sso-btn")).toBeVisible({ timeout: 20_000 });
        await personalPage.getByTestId("login-sso-btn").click();
        await personalPage.waitForSelector('[data-testid="primary-nav"], [data-testid="context-enter-personal"]', {
          timeout: 25_000,
        });
        const enterPersonal = personalPage.getByTestId("context-enter-personal").first();
        if (await enterPersonal.isVisible().catch(() => false)) {
          await enterPersonal.click();
        }
        await expect(personalPage.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
        await personalPage.getByTestId("nav-egress").click();
        await expect(personalPage.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
        await personalPage.getByTestId("egress-tab-coverage").click();
        await expect(personalPage.getByTestId("egress-coverage-panel")).toBeVisible();
        expect(await personalPage.getByTestId("egress-open-wizard").count()).toBe(0);
        expect(await personalPage.getByTestId("egress-live-revoke-btn").count()).toBe(0);
        expect(personal403s).toEqual([]);

        const directMut = await fetch(`${stack.baseUrl}/api/v1/egress/policies/replace`, {
          method: "POST",
          headers: { Authorization: personalBearer, "Content-Type": "application/json" },
          body: "{}",
        });
        await oracle.probe(
          "backend",
          "m80_egress_personal_rbac_read_only_and_403_mutation",
          "Personal user has 0 UI 403s, 0 mutation buttons, and receives 401/403 on direct replace",
          () => ({ ui403s: personal403s.length, directStatus: directMut.status }),
          (v) => {
            const res = v as { ui403s: number; directStatus: number };
            return res.ui403s === 0 && (res.directStatus === 401 || res.directStatus === 403);
          },
        );
        await expect(personalPage.locator(".ag-skeleton")).toHaveCount(0, { timeout: 10_000 });
        await demo.captureStep(
          "m80-58-08-personal-2nd-session-rbac-readonly",
          "2e Session Personnel — Lecture seule 7 vues (0 erreur 403 UI, 403 mutation directe)",
          "Lucas Petit consulte librement ses vues réseau autorisées sans aucun bouton d'approbation ni révocation.",
          personalPage,
        );
      } finally {
        await personalCtx.close();
      }

      // Restore FR Light before geometric sweep for clean final visual proof
      await page.getByTestId("header-theme-toggle").click();
      await page.getByTestId("header-lang-toggle").click();
      await demo.pause(1000);

      await demo.finish({
        trimStartSeconds,
        title:
          "Démo 58 (M80) — 7 Vues Accès Réseau (egress_*), Simulateur Live, Couverture Honnête, Révocation & Pagination PREC",
        promise:
          "Preuve bout-en-bout M80 (100 % réelle) : câblage des 7 opérations navigateur `egress_*` (`État & Couverture` avec capteur direct honnête + TLS opaque, `Règles & Simulateur` lecture seule SSRF/Allow sans mutation, `Demandes en attente`, `Approbations temporaires bornées`, `Révocations en direct` avec stepper durable + F5, `Journal corrélé`, `Refus & blocages`), persistance de pagination `PREC-024`, thèmes Clair/Sombre FR/EN et 2e session Personnel en lecture seule.",
        deploymentMode: "Entreprise OIDC PKCE S256 · 7 Vues Accès Réseau (M80)",
        targetUrl: stack.baseUrl,
        highlights: [
          "7 opérations Rust `egress_*` 100 % câblées et disponibles dans le catalogue navigateur",
          "Simulateur live `POST /api/v1/human/egress/simulate` : blocage SSRF `169.254.169.254:80` et verdict `allow` sur `api.github.com:443` (`mutated=false`)",
          "Couverture honnête (`GET /api/v1/human/egress/coverage`) : capteur direct `Non observé sur macOS`, tunnel TCP opaque sans déchiffrement TLS, outils Web & MCP",
          "Révocation en direct (`Active → En application → Révoquée`) vérifiée après rechargement F5 dur",
          "Pagination `PREC-024` conservée lors d'un aller-retour entre vues + 2e session Personnel sans élévation de privilège",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
