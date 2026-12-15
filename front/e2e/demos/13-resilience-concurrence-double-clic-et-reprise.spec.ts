import { expect, test, type Page } from "@playwright/test";
import crypto from "node:crypto";
import { existsSync } from "node:fs";
import {
  openLocalTokenDemoSession,
  startNativePersistentDemoStack,
  type DemoSessionHandle,
} from "./helpers/demo-kit.ts";

/** F5 drops the in-memory bearer by design: re-enter the same administration context, then drop the expected OIDC probe noise. */
async function reloadAndReauthenticate(demo: DemoSessionHandle, token: string, mode: "administration" | "personal") {
  const { page, watchdog } = demo;
  const consoleBefore = watchdog.consoleErrors.length;
  const httpBefore = watchdog.unexpectedHttpErrors.length;
  await page.reload({ waitUntil: "domcontentloaded" });
  const toggle = page.getByTestId("login-local-toggle");
  if (await toggle.isVisible({ timeout: 2_000 }).catch(() => false)) await toggle.click();
  await page.getByTestId("login-token-input").fill(token);
  await page.getByTestId("login-token-submit").click();
  const enter = page.getByTestId(`context-enter-${mode}`).first();
  const chooser = await enter
    .waitFor({ state: "visible", timeout: 8_000 })
    .then(() => true)
    .catch(() => false);
  if (chooser) await enter.click();
  await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
  const addedHttp = watchdog.unexpectedHttpErrors.splice(httpBefore);
  expect(addedHttp.every((e) => e.status === 404 && e.url.startsWith("/auth/oidc/"))).toBe(true);
  watchdog.consoleErrors.splice(consoleBefore, addedHttp.length);
}

function hex12(id: string): string {
  return id.replace(/-/g, "").slice(0, 12);
}

async function sessionBadge(page: Page, wsId: string): Promise<string> {
  return (await page.getByTestId(`pw-row-${wsId}`).innerText()).toLowerCase();
}

test.describe("Demo 13 — Résilience : concurrence, double-clics, F5, Back/Forward, réseau coupé", () => {
  test.setTimeout(300_000);

  test("13-resilience-concurrence-double-clic-et-reprise", async ({ browser }) => {
    const stack = await startNativePersistentDemoStack({
      gatewayPort: 18913,
      dashboardPort: 14113,
      tenantId: "00000001-0000-4000-8000-000000000013",
      enableAifmMode2: true,
    });

    try {
      const aifm = stack.aifm!;
      const inst = aifm.installationId;
      const marker = `OVPT-GUARD-LIVE-${Date.now().toString(36).toUpperCase()}`;
      const { handle: demo, trimStartSeconds } = await openLocalTokenDemoSession(browser, {
        slug: "13-resilience-concurrence-double-clic-et-reprise",
        baseUrl: stack.baseUrl,
        token: stack.adminToken,
        preferredMode: "administration",
      });
      const { page, oracle } = demo;

      // ======================================================================
      // PARTIE A — Workspace persistant : démarrages concurrents, double-clic Pause,
      // F5 en pleine opération, Back/Forward, réseau coupé puis rétabli.
      // ======================================================================
      const createWs = await aifm.apiJson<{ workspace_id: string; state: string }>(
        `/api/v1/installations/${inst}/persistent-workspaces`,
        {
          method: "POST",
          body: {
            schema_version: "aifm.persistent-workspace.v1",
            owner_principal_id: "camille@asterive",
            owner_display_name: "Camille Durand",
            label: `Workspace Unleash — Résilience (${marker})`,
            image_digest: aifm.imageDigest,
            runtime_kind: "docker",
            resources: { cpu_millicores: 500, memory_mib: 512, storage_gib: 5, pids_limit: 128 },
            idle_sleep_secs: 1800,
            ttl_secs: 86400,
            c14_relay_config: {
              relay_url: "https://engine-v1.ovpt-aifm.svc.cluster.local:8447",
              model_profile_id: "claude-haiku-managed",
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
      const workload = `aig-pw-ws-${hex12(wsId)}`;
      const volume = `aig-pw-${aifm.tenantId.replace(/-/g, "").slice(0, 8)}-${wsId.replace(/-/g, "").slice(0, 8)}`;
      const wsRow = () =>
        stack.sqliteQuery("aifm", `SELECT state, generation FROM persistent_workspaces WHERE workspace_id='${wsId}'`)[0] ?? {};

      // Two simultaneous starts: exactly one engine call wins, the other is refused (409), one container only.
      const racedStarts = await Promise.all([
        aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`, { method: "POST", body: {} }),
        aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`, { method: "POST", body: {} }),
      ]);
      await oracle.probe(
        "backend",
        "2 démarrages simultanés → exactement 1 succès + 1 refus 409",
        "statuts triés [200, 409]",
        () => racedStarts.map((r) => r.status).sort(),
        (s) => s[0] === 200 && s[1] === 409,
      );
      const firstRun = await oracle.probe(
        "runtime",
        "conteneur Podman unique en cours d’exécution après la course",
        "1 conteneur `running`",
        () => stack.podmanContainers(`name=^${workload}$`),
        (c) => c.length === 1 && c[0]?.state === "running",
      );
      const startedRow = await oracle.probe(
        "backend",
        "store AIFM : RUNNING avec une seule incarnation après la course",
        "state=RUNNING, generation=2 (1 création + 1 seul démarrage)",
        wsRow,
        (r) => r.state === "RUNNING" && r.generation === 2,
      );

      // A third start on a RUNNING workspace never replaces the live container.
      const thirdStart = await aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`, { method: "POST", body: {} });
      expect(thirdStart.status).toBe(409);
      await oracle.probe(
        "runtime",
        "start sur RUNNING : même conteneur conservé (zéro remplacement)",
        `même identifiant de conteneur ${firstRun[0]?.id}`,
        () => stack.podmanContainers(`name=^${workload}$`),
        (c) => c.length === 1 && c[0]?.id === firstRun[0]?.id,
      );

      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Actif|Running/i)).toBeVisible({ timeout: 15_000 });
      await demo.pause(1200);
      await demo.captureStep(
        "race-start-single-container",
        "Course de démarrage : 1 seul conteneur, second appel refusé",
        "Deux démarrages simultanés n’aboutissent qu’à un seul appel moteur ; le tableau de bord affiche l’état réel RUNNING.",
      );

      // Double-click on Pause: exactly one PAUSED transition, the volume is preserved.
      const pauseBefore = oracle.mutations.length;
      await Promise.all([
        page.waitForResponse(
          (r) => r.request().method() === "POST" && r.url().endsWith(`/api/v1/human/persistent-workspaces/${wsId}/pause`),
        ),
        page.getByTestId(`pw-pause-${wsId}`).dblclick(),
      ]);
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/En veille|Paused/i)).toBeVisible({ timeout: 15_000 });
      await page.waitForTimeout(1200);
      await oracle.probe(
        "ui",
        "double-clic Pause → un seul POST pause accepté",
        "exactement 1 réponse 200 sur /pause (un éventuel second appel = 409)",
        () => oracle.mutations.slice(pauseBefore).map((m) => ({ path: m.path.split("/").pop(), status: m.status })),
        (s) => s.filter((x) => x.path === "pause" && x.status === 200).length === 1 && s.every((x) => x.status === 200 || x.status === 409),
      );
      await oracle.probe("backend", "store AIFM : PAUSED", "state=PAUSED", wsRow, (r) => r.state === "PAUSED");
      await oracle.probe(
        "runtime",
        "conteneur arrêté, volume /workspace conservé",
        "0 conteneur running et volume présent",
        () => ({ running: stack.podmanContainers(`name=^${workload}$`).filter((c) => c.state === "running").length, volume: stack.podmanVolumeExists(volume) }),
        (v) => v.running === 0 && v.volume,
      );
      await demo.pause(1000);
      await demo.captureStep(
        "double-click-pause-single-transition",
        "Double-clic sur Pause : une seule transition, volume préservé",
        "Le second clic est absorbé : le store passe une seule fois à PAUSED et le volume du workspace reste intact.",
      );

      // Concurrent resumes from PAUSED: one generation bump only.
      const racedResumes = await Promise.all([
        aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`, { method: "POST", body: {} }),
        aifm.apiJson(`/api/v1/installations/${inst}/persistent-workspaces/${wsId}/start`, { method: "POST", body: {} }),
      ]);
      await oracle.probe(
        "backend",
        "2 reprises simultanées → 1 succès + 1 refus, une seule nouvelle incarnation",
        `statuts [200, 409] puis RUNNING génération ${Number(startedRow.generation) + 1}`,
        () => ({ statuses: racedResumes.map((r) => r.status).sort(), row: wsRow() }),
        (v) =>
          v.statuses[0] === 200 &&
          v.statuses[1] === 409 &&
          v.row.state === "RUNNING" &&
          v.row.generation === Number(startedRow.generation) + 1,
      );

      // F5 in the middle of a Pause: after re-authentication the UI shows exactly the stored state (no ghost state).
      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.getByTestId(`pw-pause-${wsId}`)).toBeVisible({ timeout: 15_000 });
      await page.getByTestId(`pw-pause-${wsId}`).click();
      await reloadAndReauthenticate(demo, stack.adminToken, "administration");
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId(`pw-row-${wsId}`)).toBeVisible({ timeout: 15_000 });
      await page.waitForTimeout(1500);
      await page.getByTestId("nav-refresh-btn").click();
      await page.waitForTimeout(1200);
      const storedAfterF5 = String(wsRow().state);
      await oracle.probe(
        "backend",
        "F5 pendant Pause : l’interface reflète exactement le store",
        "badge UI cohérent avec state (PAUSED ↔ En veille, RUNNING ↔ Actif)",
        async () => ({ stored: storedAfterF5, badge: await sessionBadge(page, wsId) }),
        (v) => (v.stored === "PAUSED" ? /en veille|paused/.test(v.badge) : /actif|running/.test(v.badge)),
      );
      await demo.captureStep(
        "f5-mid-operation-consistent",
        "F5 en pleine opération : aucun état fantôme",
        "Après rechargement et ré-authentification, le badge affiché correspond exactement à l’état durable du store.",
      );

      // Back / Forward between views keeps the session and renders without errors.
      await page.getByTestId("nav-approvals").click();
      await expect(page.getByTestId("approvals-view")).toBeVisible();
      await page.goBack();
      await expect(page.getByTestId("sessions-view")).toBeVisible({ timeout: 10_000 });
      await page.goForward();
      await expect(page.getByTestId("approvals-view")).toBeVisible({ timeout: 10_000 });
      await page.goBack();
      await expect(page.getByTestId(`pw-row-${wsId}`)).toBeVisible({ timeout: 10_000 });

      // Temporary network outage: honest error, then clean recovery without ghost state.
      const consoleBeforeOffline = demo.watchdog.consoleErrors.length;
      await page.context().setOffline(true);
      await page.getByTestId("nav-refresh-btn").click();
      await expect(page.getByTestId("sessions-load-error")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByTestId("primary-nav")).toBeVisible();
      await demo.pause(1100);
      await demo.captureStep(
        "network-outage-honest-error",
        "Coupure réseau : erreur explicite, session conservée",
        "Le tableau de bord signale la lecture impossible avec un bouton Réessayer, sans déconnexion ni état inventé.",
      );
      await page.context().setOffline(false);
      const offlineNoise = demo.watchdog.consoleErrors.splice(consoleBeforeOffline);
      await oracle.probe(
        "ui",
        "erreurs console pendant la coupure = uniquement des échecs réseau attendus",
        "toutes les entrées mentionnent ERR_INTERNET_DISCONNECTED / Failed to fetch",
        () => offlineNoise,
        (n) => n.every((t) => /ERR_INTERNET_DISCONNECTED|Failed to fetch|NetworkError|ERR_NETWORK/i.test(t)),
      );
      await page.getByTestId("sessions-load-error").getByRole("button").click();
      await expect(page.getByTestId("sessions-load-error")).toBeHidden({ timeout: 15_000 });
      await expect(page.getByTestId(`pw-row-${wsId}`)).toBeVisible();

      // Emergency stop with volume removal: zero residual container and volume.
      await page.getByTestId(`pw-kill-${wsId}`).click();
      await page.getByTestId("pw-kill-reason-input").fill(`Fin du test de résilience (${marker})`);
      await page.getByTestId("pw-kill-remove-volume").check();
      await page.getByTestId("pw-kill-dialog-confirm").click();
      await expect(page.getByTestId(`pw-row-${wsId}`).getByText(/Révoqué|Emergency stopped/i)).toBeVisible({ timeout: 15_000 });
      await oracle.probe(
        "backend",
        "arrêt d’urgence immédiat côté serveur (SIGKILL, sans délai de grâce de 10 s)",
        "durée serveur du POST kill < 5000 ms",
        () =>
          stack
            .logs()
            .split(/\r?\n/)
            .filter((l) => l.includes("http.request.completed") && l.includes(`/persistent-workspaces/${wsId}/kill`))
            .map((l) => (JSON.parse(l.slice(l.indexOf("{"))) as { duration_ms?: number }).duration_ms ?? -1),
        (d) => d.length > 0 && d.every((ms) => ms >= 0 && ms < 5000),
      );
      await oracle.probe(
        "runtime",
        "arrêt d’urgence : 0 conteneur et 0 volume résiduels",
        "0 conteneur, volume absent, store KILLED",
        () => ({ containers: stack.podmanContainers(`name=^${workload}$`).length, volume: stack.podmanVolumeExists(volume), state: wsRow().state }),
        (v) => v.containers === 0 && !v.volume && v.state === "KILLED",
      );

      // ======================================================================
      // PARTIE B — Sessions longues : double-clic Démarrer, 2 sessions et brouillons,
      // arguments vides / Unicode / guillemets ouverts, 3 checkpoints monotones.
      // ======================================================================
      await page.getByTestId("header-identity-trigger").click();
      await page.getByTestId("switch-context-personal").click();
      await expect(page.getByTestId("primary-nav")).toBeVisible({ timeout: 15_000 });
      await page.getByTestId("nav-sessions").click();
      await expect(page.getByTestId("ps-open-wizard-btn")).toBeVisible({ timeout: 15_000 });

      const sessions = () =>
        stack.sqliteQuery("persistent-sessions", "SELECT session_id, container_name, state, checkpoint_count FROM persistent_sessions ORDER BY created_at_ms ASC");

      await page.getByTestId("ps-open-wizard-btn").click();
      await page.getByTestId("ps-wizard-next-btn").click();
      // True rapid double-click (0ms apart, immune to slowMo 600ms accidentally hitting step-3 "Close")
      await page.getByTestId("ps-wizard-launch-btn").evaluate((el) => {
        (el as HTMLButtonElement).click();
        (el as HTMLButtonElement).click();
      });
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press("Escape");
      await oracle.probe(
        "runtime",
        "double-clic Démarrer → exactement 1 session et 1 conteneur",
        "1 ligne en base et 1 conteneur running",
        () => sessions().map((s) => ({ ...s, runtime: stack.podmanContainers(`name=^${String(s.container_name)}$`).map((c) => c.state) })),
        (rows) => rows.length === 1 && rows[0]?.runtime.length === 1 && rows[0]?.runtime[0] === "running",
      );

      await page.getByTestId("ps-open-wizard-btn").click();
      await page.getByTestId("ps-wizard-next-btn").click();
      await page.getByTestId("ps-wizard-launch-btn").click();
      await expect(page.getByTestId("ps-wizard-step-3")).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("persistent-session-card")).toHaveCount(2, { timeout: 15_000 });

      // Distinct drafts survive rapid switching between the two sessions.
      const execInput = page.getByTestId("ps-exec-input");
      await execInput.fill("/bin/echo brouillon-session-1");
      await page.getByRole("button", { name: /Session isolée #2|Isolated session #2/i }).click();
      await expect(execInput).toHaveValue("");
      await execInput.fill("/bin/echo brouillon-session-2");
      await page.getByRole("button", { name: /Session isolée #1|Isolated session #1/i }).click();
      await expect(execInput).toHaveValue("/bin/echo brouillon-session-1");
      await page.getByRole("button", { name: /Session isolée #2|Isolated session #2/i }).click();
      await expect(execInput).toHaveValue("/bin/echo brouillon-session-2");
      await page.getByRole("button", { name: /Session isolée #1|Isolated session #1/i }).click();
      await demo.pause(900);
      await demo.captureStep(
        "two-sessions-distinct-drafts",
        "2 sessions persistantes : brouillons distincts après bascules rapides",
        "Chaque session garde sa propre consigne en cours de saisie ; aucun brouillon n’est écrasé.",
      );

      // Invalid arguments are refused before any execution request.
      const execBefore = oracle.mutations.filter((m) => m.path.endsWith("/exec")).length;
      await execInput.fill("   ");
      await expect(page.getByTestId("ps-exec-submit")).toBeDisabled();
      await execInput.fill('sh -c "guillemet jamais fermé');
      await page.getByTestId("ps-exec-submit").click();
      await expect(page.getByText(/guillemets|unmatched quote/i).first()).toBeVisible({ timeout: 5_000 });
      await oracle.probe(
        "ui",
        "arguments vides / guillemets ouverts rejetés avant envoi",
        "0 POST /exec émis",
        () => oracle.mutations.filter((m) => m.path.endsWith("/exec")).length - execBefore,
        (n) => n === 0,
      );

      // Unicode arguments reach the container intact (UTF-8 end to end).
      await execInput.fill('/bin/echo "Café ✓ Zürich 東京 🚀"');
      await page.getByTestId("ps-exec-submit").click();
      await expect(page.getByText("Café ✓ Zürich 東京 🚀").first()).toBeVisible({ timeout: 15_000 });

      // Double-click then two more clicks on Checkpoint: generations 1, 2, 3 with distinct archives on disk.
      // (the UI lists the newest session first: probe all checkpoints, then pin the session that owns them)
      const checkpoints = () =>
        stack.sqliteQuery(
          "persistent-sessions",
          "SELECT session_id, generation, archive_path, sha256 FROM persistent_session_checkpoints ORDER BY created_at_ms ASC",
        );
      await page.getByTestId("ps-checkpoint-btn").first().dblclick();
      await expect(page.getByText(/Dernière sauvegarde vérifiée|Latest verified checkpoint/i).first()).toBeVisible({ timeout: 20_000 });
      await page.waitForTimeout(1500);
      await oracle.probe("backend", "double-clic Checkpoint → une seule génération", "1 checkpoint en base", () => checkpoints().length, (n) => n === 1);
      for (let i = 0; i < 2; i += 1) {
        await expect(page.getByTestId("ps-checkpoint-btn").first()).toBeEnabled({ timeout: 20_000 });
        await page.getByTestId("ps-checkpoint-btn").first().click();
        await expect.poll(() => checkpoints().length, { timeout: 20_000 }).toBe(i + 2);
      }
      await oracle.probe(
        "backend",
        "3 checkpoints : générations 1/2/3 monotones sur une même session, archives distinctes présentes sur disque",
        "generations [1,2,3], 1 session, 3 chemins distincts existants",
        () => checkpoints().map((c) => ({ session: String(c.session_id).slice(0, 8), generation: c.generation, archive_exists: existsSync(String(c.archive_path)), archive: String(c.archive_path).split("/").pop() })),
        (rows) =>
          rows.length === 3 &&
          new Set(rows.map((r) => r.session)).size === 1 &&
          rows.map((r) => r.generation).join(",") === "1,2,3" &&
          new Set(rows.map((r) => r.archive)).size === 3 &&
          rows.every((r) => r.archive_exists),
      );
      await oracle.probe(
        "audit",
        "chaîne d’audit des sessions intacte (prev_hash = hash précédent)",
        "chaque maillon pointe vers le précédent",
        () => stack.sqliteQuery("persistent-sessions", "SELECT seq, prev_hash, hash FROM persistent_session_audit ORDER BY seq ASC"),
        (rows) => rows.length > 0 && rows.every((r, i) => i === 0 || r.prev_hash === rows[i - 1]?.hash),
      );
      await demo.pause(1000);
      await demo.captureStep(
        "three-monotonic-checkpoints",
        "3 points de sauvegarde monotones (générations 1, 2, 3)",
        "Le double-clic ne crée qu’une génération ; les trois archives distinctes existent sur disque et la chaîne d’audit reste intacte.",
      );

      // Emergency stop of session #1 and double-click stop of session #2: zero running container left.
      await page.getByTestId("ps-emergency-stop-btn").first().click();
      await page.getByTestId("ps-revoke-reason-input").fill(`Arrêt d’urgence résilience (${marker})`);
      await page.getByTestId("ps-revoke-dialog-confirm").click();
      await expect(page.getByTestId("ps-revoke-dialog")).toBeHidden({ timeout: 15_000 });
      await page.getByRole("button", { name: /Session isolée #2|Isolated session #2/i }).click();
      await page.getByTestId("ps-stop-btn").first().dblclick();
      await expect.poll(
        () => sessions().filter((s) => stack.podmanContainers(`name=^${String(s.container_name)}$`).some((c) => c.state === "running")).length,
        { timeout: 30_000 },
      ).toBe(0);
      await oracle.probe(
        "runtime",
        "fin de parcours : 0 conteneur de session en cours d’exécution",
        "0 conteneur running pour les 2 sessions",
        () => sessions().map((s) => ({ state: s.state, running: stack.podmanContainers(`name=^${String(s.container_name)}$`).filter((c) => c.state === "running").length })),
        (rows) => rows.length === 2 && rows.every((r) => r.running === 0),
      );
      await demo.pause(1000);
      await demo.captureStep(
        "zero-running-container",
        "Arrêt d’urgence et arrêt propre : 0 conteneur actif",
        "Les deux sessions sont arrêtées ; le runtime Podman ne contient plus aucun conteneur actif pour ce tenant.",
      );

      await demo.finish({
        title: "13 — Résilience : concurrence, double-clics, F5, Back/Forward et coupure réseau",
        promise:
          "Sous rafales de clics, démarrages simultanés, rechargements en pleine opération et coupure réseau, ai-guard n’exécute qu’une transition par intention, n’invente aucun état et ne laisse aucun conteneur résiduel.",
        deploymentMode: "Natif `agentsandbox gateway --aifm-config --persistent-sessions-engine podman` + SQLite + Podman réel",
        targetUrl: stack.baseUrl,
        trimStartSeconds,
        highlights: [
          `Marqueur réel horodaté \`${marker}\` propagé dans le workspace, les arrêts d’urgence et l’audit.`,
          "2 démarrages et 2 reprises simultanés : exactement 1 succès + 1 refus `409`, un seul conteneur (même identifiant conservé sur un start en RUNNING).",
          "Double-clic Pause / Démarrer / Checkpoint / Arrêter : une seule transition prouvée en base et dans le runtime Podman.",
          "F5 en pleine opération, Back/Forward et coupure réseau : interface alignée sur le store, erreur honnête puis reprise propre.",
          "Arguments vides et guillemets ouverts refusés avant envoi (`0` POST), Unicode transmis intact jusqu’au conteneur.",
          "3 checkpoints monotones (générations 1/2/3, archives distinctes sur disque), chaîne d’audit intacte, `0` conteneur/volume résiduel.",
        ],
      });
    } finally {
      await stack.stop();
    }
  });
});
