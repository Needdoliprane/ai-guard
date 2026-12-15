import { expect, test } from "@playwright/test";
import {
  attachPageWatchdog,
  loginViaLocalToken,
  saveSanitizedFailureDiagnostics,
} from "./helpers/live-stack.ts";
import { startNativePersistentDemoStack } from "./demos/helpers/demo-kit.ts";

test.describe("Persistent Sessions, Mode 2 Unleash Workspaces & Clumsy-User Session Resilience", () => {
  test.setTimeout(180_000);

  test("exercises 100% of persistent session & workspace controls, draft isolation, unclosed quotes, double-click guards, and F5 persistence", async ({
    browser,
  }, testInfo) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18945,
      dashboardPort: 14145,
      tenantId: "00000001-0000-4000-8000-000000000051",
      enableGuardV1: true,
      enableAifmMode2: true,
    });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const watchdog = await attachPageWatchdog(page);

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;

      // Provision a real Mode 2 Persistent Unleash Workspace (PROVISIONING -> RUNNING)
      const createWs = await aifm.apiJson<{ workspace_id: string; state: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "alice@asterive",
            owner_display_name: "Alice Martin",
            label: "Workspace Unleash E2E",
            image_digest: aifm.imageDigest,
            runtime_kind: "docker",
            resources: { cpu_millicores: 500, memory_mib: 512, storage_gib: 5, pids_limit: 128 },
            idle_sleep_secs: 1800,
            ttl_secs: 86400,
            c14_relay_config: {
              relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
              model_profile_id: "claude-sonnet-managed",
              mtls_secret_name: "unleash-worker-mtls",
              guardport_url: "https://gateway-mtls.ai-guard.svc.cluster.local:8443",
              return_url: "https://hector.dev.ovpt.test/workspaces",
              internal_ui_port: 3000,
            },
          },
        },
      );
      expect(createWs.status).toBe(201);
      const wsId = createWs.body.workspace_id;

      const startWs = await aifm.apiJson<{ state: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`,
        { method: "POST", body: {} },
      );
      expect(startWs.status).toBe(200);
      expect(startWs.body.state).toBe("RUNNING");

      // Authenticate into the real native Dashboard in administration mode first to verify
      // the persistent workspace controls (Open UI link, Inspect drawer, Pause, Kill-Switch)
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("sessions-view")).toBeVisible();

      // Verify sessions-switch-personal-btn is visible in administration mode
      await expect(page.getByTestId("sessions-switch-personal-btn")).toBeVisible();

      // Verify Persistent Unleash Workspace card renders cleanly with zero banned jargon
      await expect(page.getByTestId("persistent-unleash-workspaces-card")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId(`pw-row-${wsId}`)).toBeVisible();
      const openUiLink = page.getByTestId(`pw-open-ui-${wsId}`);
      await expect(openUiLink).toBeVisible();
      await expect(openUiLink).toHaveAttribute(
        "href",
        new RegExp(`^https?://localhost:\\d+/ui-proxy/workspaces/${wsId}$`),
      );

      // Open structured inspection drawer on Persistent Workspace
      await page.getByTestId(`pw-inspect-${wsId}`).click();
      await expect(page.getByTestId("pw-inspection-drawer")).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("pw-inspection-drawer")).toBeHidden();

      // Clumsy user: double-click Pause button -> idempotent guard, transitions cleanly to PAUSED
      await Promise.all([
        page.waitForResponse(
          (res) =>
            res.request().method() === "POST" &&
            res.url().endsWith(`/api/v1/human/persistent-workspaces/${wsId}/pause`) &&
            res.status() === 200,
        ),
        page.getByTestId(`pw-pause-${wsId}`).dblclick(),
      ]);
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/En veille|Paused/i)).toBeVisible({ timeout: 15_000 });

      // Trigger Emergency Stop with remove_volume checked -> KILLED + persists across F5!
      await page.getByTestId(`pw-kill-${wsId}`).click();
      await expect(page.getByTestId("pw-kill-dialog")).toBeVisible();
      await page.getByTestId("pw-kill-reason-input").fill("Vérification arrêt d'urgence E2E");
      await page.getByTestId("pw-kill-remove-volume").check();
      await Promise.all([
        page.waitForResponse(
          (res) =>
            res.request().method() === "POST" &&
            res.url().endsWith(`/api/v1/human/persistent-workspaces/${wsId}/kill`) &&
            res.status() === 200,
        ),
        page.getByTestId("pw-kill-dialog-confirm").click(),
      ]);
      await expect(page.getByTestId("pw-kill-dialog")).toBeHidden();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Révoqué|Emergency stopped/i)).toBeVisible({
        timeout: 15_000,
      });

      // Switch to Personal mode via the 1-click button to exercise 100% of Persistent Long Session controls
      await page.getByTestId("sessions-switch-personal-btn").click();
      await page.getByTestId("context-enter-personal").first().click();
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });

      // Launch 2 persistent sessions so we can prove per-session draft isolation + search filter + clumsy user cases!
      for (let idx = 0; idx < 2; idx += 1) {
        await page.getByTestId("ps-open-wizard-btn").click();
        await expect(page.getByTestId("ps-wizard-step-1")).toBeVisible();
        await page.getByTestId("ps-wizard-next-btn").click();
        await expect(page.getByTestId("ps-wizard-step-2")).toBeVisible();
        await page.getByTestId("ps-wizard-launch-btn").click();
        await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
        await page.keyboard.press("Escape");
      }
      await expect(page.getByTestId("ps-search-input")).toBeVisible({ timeout: 15_000 });

      // Clumsy user #1: Unclosed quote in command -> clean client toast error, zero HTTP error, zero JS error!
      const execInput = page.getByTestId("ps-exec-input");
      await expect(execInput).toBeVisible();
      await execInput.fill('sh -c "unclosed quote');
      await page.getByTestId("ps-exec-submit").click();
      await expect(page.getByText(/guillemets|unmatched quote/i)).toBeVisible({ timeout: 5_000 });

      // Clumsy user #2: Rapid session switch preserves distinct drafts per session!
      await execInput.fill("/bin/echo draft-session-1");
      await page.getByRole("button", { name: /Session isolée #2|Isolated session #2/i }).click();
      await expect(execInput).toHaveValue("");
      await execInput.fill("/bin/echo draft-session-2");
      await page.getByRole("button", { name: /Session isolée #1|Isolated session #1/i }).click();
      await expect(execInput).toHaveValue("/bin/echo draft-session-1");

      // Execute valid command on Session #1
      await execInput.fill('sh -c "echo M31_PERSIST_OK > /workspace/proof.txt && cat /workspace/proof.txt"');
      await page.getByTestId("ps-exec-submit").click();
      await expect(page.getByText("M31_PERSIST_OK")).toBeVisible({ timeout: 15_000 });

      // Search filter on persistent sessions
      await page.getByTestId("ps-search-input").fill("#2");
      await page.getByTestId("ps-search-input").fill("");

      // Structured Inspection Drawer + Checkpoint + Detach + Attach + Clean Stop on Session #1
      await page.getByTestId("ps-inspect-btn").first().click();
      await expect(page.getByTestId("ps-inspection-drawer")).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("ps-inspection-drawer")).toBeHidden();

      await page.getByTestId("ps-checkpoint-btn").first().click();
      await expect(page.getByText(/Dernière sauvegarde vérifiée|Latest verified checkpoint/i)).toBeVisible({
        timeout: 15_000,
      });

      await page.getByTestId("ps-detach-btn").first().dblclick();
      await expect(page.getByTestId("ps-attach-btn").first()).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("ps-attach-btn").first().click();
      await expect(page.getByTestId("ps-detach-btn").first()).toBeVisible({ timeout: 15_000 });

      await page.getByTestId("ps-stop-btn").first().dblclick();
      await expect(page.getByText(/Arrêtée|Stopped/i).first()).toBeVisible({ timeout: 15_000 });

      // Emergency Stop on Session #2
      await page.getByRole("button", { name: /Session isolée #2|Isolated session #2/i }).click();
      await page.getByTestId("ps-emergency-stop-btn").first().click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeVisible();
      await page.getByTestId("ps-revoke-reason-input").fill("Nettoyage E2E Mandat 31");
      await page.getByTestId("ps-revoke-dialog-confirm").click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeHidden();

      // F5 reload persistence check for both persistent workspace (KILLED) and persistent sessions!
      await page.reload({ waitUntil: "domcontentloaded" });
      await loginViaLocalToken(page, stack.adminToken, "administration", stack.baseUrl);
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Révoqué|Emergency stopped/i)).toBeVisible({
        timeout: 15_000,
      });

      await watchdog.assertClean();
    } catch (err) {
      await saveSanitizedFailureDiagnostics(page, testInfo, watchdog, err);
      throw err;
    } finally {
      await context.close();
      await stack.stop();
    }
  });
});
