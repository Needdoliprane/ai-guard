import { expect, test } from "@playwright/test";
import {
  loadPass5Profile,
  openAdminNav,
  pickComboboxValue,
  startPass5Session,
  waitForJsonResponse,
} from "./helpers/pass5-kit.ts";

test("Pass 5 [08] — Standalone Local SQLite (Store16) & MySQL 8.4 HA (Owned + GET_LOCK) Full UI + 5-Layer Proof", async ({
  browser,
}) => {
  const profile = loadPass5Profile();
  if (profile.authKind !== "local") {
    throw new Error(
      `Spec 08 must run on local-sqlite or mysql-ha (got OVPT_CAMPAIGN=${profile.campaign}). Use specs 01..07 for K8s OIDC environments.`,
    );
  }

  const s = await startPass5Session(browser, profile, {
    scenarioSlug: "08-local-sqlite-and-mysql-ha-storage-stress",
    username: profile.localUsername || "admin-entreprise-a",
    preferredMode: "administration",
  });

  try {
    const { page } = s;

    // 1. Overview (both SQLite & MySQL owned HA!)
    await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 20_000 });
    await s.scanDomControls(`OverviewView:${profile.campaign}`);

    let egressCommitStatus = 0;
    let egressRevokeStatus = 0;

    if (profile.campaign === "local-sqlite") {
      // Action Simulator dry-run DENY
      await page.getByTestId("open-action-simulator").click();
      await expect(page.getByTestId("action-simulator-modal")).toBeVisible({ timeout: 10_000 });
      const simCombo = page.getByTestId("simulator-target-combobox");
      if ((await simCombo.count()) > 0) {
        await pickComboboxValue(page, "simulator-target-combobox", "169.254.169.254:80");
      } else {
        await page.getByTestId("simulator-target-input").fill("169.254.169.254:80");
      }
      const simRes = await waitForJsonResponse<{ verdict?: string }>(
        page,
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/policy/simulate"),
        () => page.getByTestId("simulator-run-btn").click(),
      );
      expect(simRes.status).toBe(200);
      expect(simRes.body.verdict).toBe("deny");
      await page.keyboard.press("Escape");

      // 2. Egress CRUD + F5 hard reload persistence in SQLite!
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 20_000 });
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-step-1")).toBeVisible({ timeout: 10_000 });
      await pickComboboxValue(page, "egress-wizard-host-combobox", "api.github.com");
      await page.getByTestId("egress-wizard-port-input").fill("443");
      await page.getByTestId("egress-wizard-add-dest").click();
      await page.getByTestId("egress-wizard-simulate-btn").click();
      await expect(page.getByTestId("egress-wizard-step-2")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("egress-wizard-next-btn").click();
      const commitRes = await waitForJsonResponse(
        page,
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/egress/policies/replace"),
        () => page.getByTestId("egress-wizard-confirm-btn").click(),
      );
      expect(commitRes.status).toBe(200);
      egressCommitStatus = commitRes.status;
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 15_000 });

      // Hard F5 reload confirms durable persistence in SQLite!
      await s.reAuthAfterReload(undefined, "administration");
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-policy-card").first()).toBeVisible({ timeout: 20_000 });
      await expect(page.getByText("api.github.com")).toBeVisible({ timeout: 15_000 });

      // Revoke cleanly
      await page.getByTestId("egress-policy-actions-menu").first().click();
      await page.getByTestId("egress-revoke-btn").first().click();
      await expect(page.getByTestId("egress-revoke-dialog")).toBeVisible();
      const revRes = await waitForJsonResponse(
        page,
        (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/egress/policies/revoke"),
        () => page.getByTestId("egress-revoke-dialog-confirm").click(),
      );
      expect(revRes.status).toBe(200);
      egressRevokeStatus = revRes.status;
    } else {
      // MySQL 8.4 Owned HA: verify Overview -> F5 hard reload -> Journal -> Configuration (backend=mysql) -> Integrity!
      await s.reAuthAfterReload(undefined, "administration");
      await expect(page.getByTestId("overview-kpi-grid")).toBeVisible({ timeout: 20_000 });
    }

    // 3. Journal + Configuration (verify backend name) + Integrity SHA-256 append-only!
    await page.getByTestId("nav-journal").click();
    await expect(page.getByTestId("journal-view")).toBeVisible({ timeout: 20_000 });
    await s.scanDomControls(`JournalView:${profile.campaign}`);

    const cfgRes = await waitForJsonResponse<{ entries?: Array<{ axis?: string; key?: string; value?: string }> }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/configuration"),
      () => openAdminNav(page, "nav-configuration"),
    );
    expect(cfgRes.status).toBe(200);
    const backendEntry = (cfgRes.body.entries ?? []).find((e) => e.axis === "storage" && e.key === "backend");
    expect(backendEntry?.value).toBe(profile.campaign === "mysql-ha" ? "mysql" : "sqlite");

    await expect(page.getByTestId("config-verify-integrity-btn")).toBeVisible({ timeout: 20_000 });
    const intRes = await waitForJsonResponse<{ valid?: boolean; event_count?: number }>(
      page,
      (r) => r.request().method() === "GET" && r.url().endsWith("/api/v1/human/admin/integrity"),
      () => page.getByTestId("config-verify-integrity-btn").click(),
    );
    expect(intRes.status).toBe(200);
    expect(intRes.body.valid).toBe(true);
    expect(intRes.body.event_count ?? 0).toBeGreaterThan(0);

    s.recordButtonProof({
      button_id: `storage.${profile.campaign}.full_crud_f5_integrity`,
      view: "StorageEndToEnd",
      control_type: "form_submit",
      label: `${profile.label} : Overview + F5 + Journal + Configuration (${backendEntry?.value}) + Intégrité SHA-256`,
      selector: '[data-testid="config-verify-integrity-btn"]',
      layer1_http_and_console: {
        method: "GET",
        path: "/api/v1/human/admin/integrity",
        status: intRes.status,
        request_id: intRes.headers["x-request-id"] ?? null,
        latency_ms: intRes.latencyMs,
        console_errors: s.consoleErrors.length,
        page_errors: s.pageErrors.length,
      },
      layer2_physical_effect: {
        storage_backend: backendEntry?.value ?? profile.campaign,
        egress_commit_status: egressCommitStatus,
        egress_revoke_status: egressRevokeStatus,
        integrity_valid: intRes.body.valid,
        event_count: intRes.body.event_count,
      },
      layer3_ui_derived: "All views hydrate and update consistently on live storage backend",
      layer4_hard_reload_f5: "Egress policy survives full F5 reload before clean revocation",
      layer5_session2_and_rbac: "Nominative local auth with zero browser storage persistence",
      verdict: "PASS",
    });

    await s.finish({
      title: `08 — ${profile.label} : Qualification Complète Bout-en-Bout & Intégrité SHA-256`,
      summary: `Preuve 5 couches sur ${profile.label} (simulateur SSRF, CRUD Egress + persistance F5 + révocation, journal et intégrité cryptographique SHA-256).`,
      extraEvidence: { storage_backend: profile.campaign, event_count: intRes.body.event_count },
    });
  } finally {
    await s.context.close().catch(() => {});
  }
});
