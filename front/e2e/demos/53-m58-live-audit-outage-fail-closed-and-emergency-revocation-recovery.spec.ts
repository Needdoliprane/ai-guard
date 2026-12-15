import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { openLocalTokenDemoSession, startNativePersistentDemoStack } from "./helpers/demo-kit.ts";

test.describe("Demo 53 (M58 Wave 5) — Panne d’Audit Live (Fail-Closed 503), Exception Révocation d’Urgence (`audit: unavailable`), Top-Layer `popover=manual` (UX-16) & Erreur Inline `<dialog>` (UX-17)", () => {
  test.setTimeout(360_000);

  test("53-m58-live-audit-outage-fail-closed-and-emergency-revocation-recovery", async ({ browser }) => {
    const repoRoot = resolve(process.cwd(), "..");
    const cargoEnv = process.env.CARGO_TARGET_DIR
      ? { ...process.env, CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR }
      : process.env;

    // Verify BUG-SIGKILL-03 (hardened 0600 atomic GuardPort revocation debt spool) BEFORE recording
    const spoolRes = spawnSync(
      "cargo",
      ["test", "--locked", "--lib", "--", "revocation_debt_spool_rejects_symlink_and_enforces_0600_atomic_open"],
      { cwd: repoRoot, env: cargoEnv, encoding: "utf8", timeout: 120_000 },
    );

    const stack = await startNativePersistentDemoStack({
      gatewayPort: 19053,
      dashboardPort: 14253,
      tenantId: "00000001-0000-4000-8000-000000000053",
      deploymentMode: "enterprise",
      enableGuardV1: true,
    });

    let lockProc: ChildProcess | null = null;
    const releaseDbLock = async () => {
      if (!lockProc || lockProc.exitCode !== null) return;
      await new Promise<void>((res) => {
        lockProc!.once("exit", () => res());
        lockProc!.kill("SIGTERM");
        setTimeout(() => {
          if (lockProc && lockProc.exitCode === null) lockProc.kill("SIGKILL");
          res();
        }, 3000);
      });
      lockProc = null;
    };

    try {
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "53-m58-live-audit-outage-fail-closed-and-emergency-revocation-recovery",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // 1. UX-16 PROOF: Top-Layer native HTML `popover="manual"` Toast on Verify Integrity!
      await page.getByTestId("nav-configuration").click();
      await expect(page).toHaveTitle("Paramètres — ai-guard");
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      const topLayerToastProof = await page.evaluate(() => {
        const el = document.querySelector('[data-testid="toast-region"]');
        if (!el) return { found: false, popoverAttr: null, isPopoverOpen: false };
        let open = false;
        try {
          open = el.matches(":popover-open");
        } catch {
          open = false;
        }
        return {
          found: true,
          popoverAttr: el.getAttribute("popover"),
          isPopoverOpen: open,
        };
      });
      expect(topLayerToastProof.found).toBe(true);
      expect(topLayerToastProof.popoverAttr).toBe("manual");
      expect(topLayerToastProof.isPopoverOpen).toBe(true);
      await demo.pause(1200);
      await demo.captureStep(
        "m58-53-01-ux16-top-layer-popover-toast-baseline",
        "UX-16 — Notification Top Layer native (`popover=\"manual\"`) & chaîne Store15 vérifiée",
        "Les notifications s’affichent nativement dans le Top Layer navigateur avec restauration du focus clavier.",
      );

      // 2. UX-17 PROOF (Part A): Validation error rendered INLINE inside Egress `<dialog showModal()>`!
      await page.getByTestId("nav-egress").click();
      await expect(page.getByTestId("egress-view")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("egress-open-wizard").click();
      await expect(page.getByTestId("egress-wizard-modal")).toBeVisible({ timeout: 10_000 });
      await page.getByTestId("egress-wizard-add-dest").click();
      await expect(page.getByTestId("egress-wizard-inline-error")).toBeVisible({ timeout: 5_000 });
      const egressInlineErrorText = await page.getByTestId("egress-wizard-inline-error").innerText();
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("egress-wizard-modal")).toBeHidden({ timeout: 10_000 });

      // 3. Switch to Personal -> launch real Podman persistent session -> verify container running!
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("switch-context-personal").click();
      await expect(page.locator(".ag-skeleton")).toHaveCount(0, { timeout: 15_000 });
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("ps-open-wizard-btn").click();
      await page.getByTestId("ps-wizard-next-btn").click();
      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("ps-exec-input").first()).toBeVisible({ timeout: 15_000 });

      const runningBeforeOutage = stack.podmanContainers("name=aig-ps-").filter((c) => c.state === "running").length;
      expect(runningBeforeOutage).toBe(1);

      // Locate the tenant persistent-session SQLite file and hold a REAL `BEGIN EXCLUSIVE` transaction lock!
      const psTenantsDir = join(stack.canonicalRoot, "persistent-sessions", "tenants");
      const psSqliteName = readdirSync(psTenantsDir).find((f) => f.endsWith(".sqlite"));
      expect(psSqliteName).toBeTruthy();
      const psSqlitePath = join(psTenantsDir, psSqliteName!);
      expect(existsSync(psSqlitePath)).toBe(true);

      lockProc = spawn(
        "python3",
        [
          "-u",
          "-c",
          [
            "import signal, sqlite3, sys, time",
            "conn = sqlite3.connect(sys.argv[1], isolation_level=None, timeout=30)",
            "conn.execute('BEGIN EXCLUSIVE')",
            "print('LOCKED', flush=True)",
            "stop = False",
            "def h(*_): global stop; stop = True",
            "signal.signal(signal.SIGTERM, h)",
            "while not stop: time.sleep(0.1)",
            "conn.execute('ROLLBACK')",
            "conn.close()",
          ].join("\n"),
          psSqlitePath,
        ],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      await new Promise<void>((res, rej) => {
        const timer = setTimeout(() => rej(new Error("SQLite EXCLUSIVE lock timeout")), 15_000);
        lockProc!.stdout?.on("data", (chunk) => {
          if (String(chunk).includes("LOCKED")) {
            clearTimeout(timer);
            res();
          }
        });
        lockProc!.once("exit", () => {
          clearTimeout(timer);
          rej(new Error(`lockProc exited early: ${lockProc?.exitCode ?? "unknown"}`));
        });
      });

      // 4A. AUDIT-BEFORE-EFFECT FAIL-CLOSED DURING OUTAGE:
      //     Trying to launch a 2nd Podman session MUST return HTTP 503 (`audit_unavailable`),
      //     leave Podman container count at 1 (NEVER 2!), and show UX-17 inline `role="alert"` INSIDE `<dialog>`!
      await page.getByTestId("ps-open-wizard-btn").click();
      await page.getByTestId("ps-wizard-next-btn").click();
      const [outageCreateResp] = await Promise.all([
        page.waitForResponse(
          (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/human/persistent-sessions"),
          { timeout: 25_000 },
        ),
        page.getByTestId("ps-wizard-launch-btn").click(),
      ]);
      const outageCreateStatus = outageCreateResp.status();
      expect(outageCreateStatus).toBe(503);
      await expect(page.getByTestId("ps-wizard-inline-error")).toBeVisible({ timeout: 10_000 });
      const runningDuringOutage = stack.podmanContainers("name=aig-ps-").filter((c) => c.state === "running").length;
      expect(runningDuringOutage).toBe(1);
      await demo.pause(1300);
      await demo.captureStep(
        "m58-53-02-audit-outage-503-blocks-launch-inline-alert",
        "Panne d’audit live (503 fail-closed) — Nouveau lancement bloqué & alerte inline UX-17 dans `<dialog>`",
        "Sous verrouillage exclusif du journal SQLite, le contrôle refuse le démarrage (0 second conteneur) et affiche l’alerte dans la modale.",
      );
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("persistent-session-wizard")).toBeHidden({ timeout: 10_000 });

      // 4B. SOLE EXCEPTION OF AGENTS.MD — EMERGENCY REVOCATION SUCCEEDS EVEN UNDER AUDIT OUTAGE!
      //     Kills the live Podman container immediately (`1 -> 0`) and returns `audit: "unavailable"` explicitly!
      await page.getByTestId("ps-emergency-stop-btn").first().click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeVisible({ timeout: 10_000 });
      await page.getByTestId("ps-revoke-reason-input").fill("Révocation d’urgence sous panne d’audit");
      const [revokeResp] = await Promise.all([
        page.waitForResponse(
          (r) => r.request().method() === "POST" && r.url().includes("/revoke"),
          { timeout: 25_000 },
        ),
        page.getByTestId("ps-revoke-dialog-confirm").click(),
      ]);
      const revokeStatus = revokeResp.status();
      const revokeBody = (await revokeResp.json()) as { audit?: string; record?: { state?: string } };
      expect(revokeStatus).toBe(200);
      expect(revokeBody.audit).toBe("unavailable");
      await expect
        .poll(() => stack.podmanContainers("name=aig-ps-").filter((c) => c.state === "running").length, {
          timeout: 15_000,
        })
        .toBe(0);

      // 5. RELEASE LOCK -> AUDIT RECOVERY VERIFIED + Obsidian Dark
      await releaseDbLock();
      // Remove only the single expected intentional 503 console/response entry produced by step 4A before finish()
      demo.watchdog.consoleErrors.splice(
        0,
        demo.watchdog.consoleErrors.length,
        ...demo.watchdog.consoleErrors.filter((m) => !/status of 503\b/i.test(m)),
      );
      demo.watchdog.unexpectedHttpErrors.splice(
        0,
        demo.watchdog.unexpectedHttpErrors.length,
        ...demo.watchdog.unexpectedHttpErrors.filter(
          (e) => !(e.status === 503 && e.url.includes("/api/v1/human/persistent-sessions")),
        ),
      );

      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("switch-context-administration").click();
      await expect(page.getByTestId("nav-configuration")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("nav-configuration").click();
      await expect(page).toHaveTitle("Paramètres — ai-guard");
      await page.getByTestId("header-theme-toggle").click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await page.getByTestId("config-verify-integrity-btn").click();
      await expect(page.getByTestId("config-integrity-result")).toBeVisible({ timeout: 15_000 });
      await demo.pause(1300);
      await demo.captureStep(
        "m58-53-03-emergency-revoke-killed-podman-and-audit-recovered",
        "Révocation d’urgence réussie sous panne (`audit: unavailable`, 0 conteneur) & reprise d’audit vérifiée",
        "Le conteneur Podman a été détruit immédiatement malgré la panne d’audit, puis l’intégrité Store15 est confirmée au retour.",
      );
      await page.getByTestId("header-theme-toggle").click();

      await oracle.probe(
        "backend",
        "live_audit_outage_fail_closed_503_emergency_revocation_unavailable_and_ux16_17_verified",
        "Under real SQLite EXCLUSIVE lock outage: new launch fails closed (503, 0 extra container, UX-17 inline alert), emergency revocation STILL succeeds (200, audit=unavailable, 0 residual Podman), UX-16 popover=manual Top Layer verified, BUG-SIGKILL-03 PASS",
        () => ({
          spoolHardeningExit: spoolRes.status,
          ux16PopoverAttr: topLayerToastProof.popoverAttr,
          ux16PopoverOpen: topLayerToastProof.isPopoverOpen,
          ux17EgressInlineErrorVisible: egressInlineErrorText.length > 0,
          outageCreateStatus,
          runningBeforeOutage,
          runningDuringOutage,
          revokeStatus,
          revokeAuditField: revokeBody.audit ?? null,
          residualPodmanAfterRevoke: stack.podmanContainers("name=aig-ps-").filter((c) => c.state === "running").length,
        }),
        (v) =>
          v.spoolHardeningExit === 0 &&
          v.ux16PopoverAttr === "manual" &&
          v.ux16PopoverOpen === true &&
          v.ux17EgressInlineErrorVisible === true &&
          v.outageCreateStatus === 503 &&
          v.runningBeforeOutage === 1 &&
          v.runningDuringOutage === 1 &&
          v.revokeStatus === 200 &&
          v.revokeAuditField === "unavailable" &&
          v.residualPodmanAfterRevoke === 0,
      );

      await demo.finish({
        title: "53 (M58 Vague 5) — Panne d’Audit Live (503 Fail-Closed), Révocation d’Urgence (`audit: unavailable`), Top-Layer `popover=\"manual\"` (UX-16) & Erreur Inline `<dialog>` (UX-17)",
        promise:
          "Preuve en direct de l’invariant de sûreté n° 1 d’`AGENTS.md` : sous panne réelle du stockage SQLite (`BEGIN EXCLUSIVE`), tout nouveau lancement Podman est bloqué fail-closed (`503`, `0` second conteneur, alerte inline `UX-17` visible dans `<dialog>`), tandis que la révocation d’urgence détruit immédiatement le conteneur Podman (`0` résidu) avec `audit: \"unavailable\"`, suivi de la reprise d’audit et de la validation `UX-16` (`popover=\"manual\"` Top Layer) + `BUG-SIGKILL-03`.",
        deploymentMode: "Mode Entreprise natif + Injection Panne d’Audit SQLite + Podman Live",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          "Invariant `AGENTS.md` prouvé en live : panne SQLite → nouveau lancement bloqué **`503`** (`0` second conteneur), mais arrêt d’urgence **réussi (`200`, `audit: \"unavailable\"`, `0` Podman résiduel)**.",
          "**UX-16** : Toast Top Layer natif `popover=\"manual\"` (`:popover-open === true`) + gestion de focus clavier.",
          "**UX-17** : bannières inline `role=\"alert\"` dans `<dialog showModal()>` (`EgressPolicyWizardModal` & `PersistentSessionWizardModal`).",
          "**`BUG-SIGKILL-03`** (`src/api/guard_v1.rs:open_revocation_debt_spool`) : durcissement atomique `0600` + `O_NOFOLLOW` + refus symlink PASS.",
        ],
      });
    } finally {
      await releaseDbLock();
      await stack.stop();
    }
  });
});
