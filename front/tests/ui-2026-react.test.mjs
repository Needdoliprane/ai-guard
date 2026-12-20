// Verifies 2026 React + Tailwind v4 + Radix + lucide-react + Recharts packaging,
// offline bundle hygiene (zero CDN/remote fonts), CSP-strict compatibility, and OSS license hygiene.
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const frontRoot = fileURLToPath(new URL("../", import.meta.url));
const pkg = JSON.parse(readFileSync(join(frontRoot, "package.json"), "utf8"));
const lock = JSON.parse(readFileSync(join(frontRoot, "package-lock.json"), "utf8"));

test("persistent sessions distinguish initial loading, a failed read and an empty collection", () => {
  const view = readFileSync(join(frontRoot, "src/views/SessionsView.tsx"), "utf8");
  const deck = view.split('data-testid="persistent-sessions-section"')[1].split("<EmptyState")[0];
  assert.ok(deck.includes('data-testid="ps-load-error"'));
  assert.ok(deck.includes('role="status"'));
  const load = view.split('if (psRes.status === "fulfilled"')[1].split('if (wsRes.status')[0];
  assert.ok(load.includes("setPsReadFailed(false)"));
  const failed = load.split('psRes.status === "rejected"')[1];
  assert.doesNotMatch(failed, /status === 404/);
  for (const reset of ["setPsReadFailed(true)", "setPersistentSessions([])", "setPsRevokeTarget(null)", "setPsInspectRecord(null)"]) {
    assert.ok(failed.includes(reset), reset);
  }
});

test("persistent exec shows incomplete streams independently even if the captured text is empty", () => {
  const view = readFileSync(join(frontRoot, "src/views/SessionsView.tsx"), "utf8");
  const panel = view.split("{psLastExec &&")[1].split("{psLastCheckpoint &&")[0];
  for (const stream of ["stdout", "stderr"]) {
    assert.ok(panel.includes(`{psLastExec.${stream}_truncated ?`), stream);
  }
  const exec = view.split("const handlePsExec =")[1].split("} catch")[0];
  assert.match(exec, /res\.exit_code !== 0.*toast\.error/);
});

test("workspace failures remain visible and cannot offer stale actions", () => {
  const view = readFileSync(join(frontRoot, "src/views/SessionsView.tsx"), "utf8");
  assert.ok(view.includes('data-testid="pw-load-error"'), "missing workspace error state");
  assert.ok(view.includes("wsReadFailed || wsBusyIds.has(ws.workspace_id)"), "stale or busy rows need disabled actions");
  assert.ok(view.includes("loading={wsKillTarget !== null && wsBusyIds.has(wsKillTarget.workspace_id)}"));
  assert.ok(view.includes("setWsReadFailed(false)"), "a successful retry must clear the failure");
  for (const action of ["handleWorkspacePause", "handleWorkspaceKillConfirm"]) {
    const handler = view.split(`const ${action} =`)[1].split("} finally {")[0];
    assert.match(
      handler.split("} catch (err) {")[1],
      /await loadTargetsAndSessions\(\)/,
      `${action} must refresh durable state when the runtime fails after commit`,
    );
  }
});

test("UX-10/11/12 (WCAG 2.2 AA): skip-to-main link, dynamic document.title per view, and zero raw ISO timestamp on integrity facade", () => {
  const app = readFileSync(join(frontRoot, "src/App.tsx"), "utf8");
  assert.ok(app.includes('data-testid="skip-to-main"'), "App.tsx must provide WCAG 2.4.1 skip-to-main link");
  assert.ok(app.includes('id="main-content"'), "App.tsx <main> must expose #main-content target");
  assert.ok(app.includes("document.title ="), "App.tsx must update document.title per active view (WCAG 2.4.2)");
  const cfg = readFileSync(join(frontRoot, "src/views/ConfigurationView.tsx"), "utf8");
  assert.ok(
    !cfg.includes('<span className="font-mono text-[11px]">{integrity.read_receipt.received_at}</span>'),
    "ConfigurationView must format received_at cleanly on the facade instead of leaking raw ISO-8601 UTC",
  );
  assert.ok(cfg.includes("Intl.DateTimeFormat"), "ConfigurationView must format human time with Intl.DateTimeFormat");
});

test("la stack 2026 utilise React 19, Tailwind v4, Radix UI, lucide-react et Recharts sans dépendances interdites", () => {
  const deps = pkg.dependencies ?? {};
  const devDeps = pkg.devDependencies ?? {};
  assert.ok(deps.react && deps["react-dom"], "React 19 présent");
  assert.ok(deps["lucide-react"], "lucide-react présent");
  assert.ok(deps.recharts, "recharts présent");
  assert.ok(
    deps["@radix-ui/react-tabs"] && deps["@radix-ui/react-switch"] && deps["@radix-ui/react-tooltip"],
    "primitives Radix accessibles présentes",
  );
  assert.ok(devDeps.tailwindcss && devDeps["@tailwindcss/vite"], "Tailwind CSS v4 présent");
  // @radix-ui/react-select pulls in react-remove-scroll which injects inline <style> tags rejected by strict CSP.
  assert.equal(deps["@radix-ui/react-select"], undefined, "aucun injecteur inline-style interdit sous CSP strict");
});

test("toutes les dépendances verrouillées dans package-lock.json portent une licence permissive compatible V1", () => {
  const allowedTokens = new Set([
    "MIT",
    "Apache-2.0",
    "ISC",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "CC0-1.0",
    "BlueOak-1.0.0",
    "Python-2.0",
  ]);
  const isPermissiveSpdx = (expr) => {
    if (typeof expr !== "string" || !expr.trim()) return false;
    const tokens = expr
      .replace(/[()]/g, " ")
      .split(/\s+(?:AND|OR)\s+/i)
      .map((s) => s.trim())
      .filter(Boolean);
    return tokens.length > 0 && tokens.every((tok) => allowedTokens.has(tok));
  };
  const packages = lock.packages ?? {};
  const checked = Object.entries(packages).filter(([k]) => k.startsWith("node_modules/"));
  assert.ok(checked.length >= 20, "package-lock.json contient l’arbre des dépendances");
  for (const [name, meta] of checked) {
    if (meta.dev) continue; // Check every runtime dependency strictly
    assert.ok(
      isPermissiveSpdx(meta.license),
      `Dépendance runtime ${name} avec licence inattendue : ${String(meta.license)}`,
    );
  }
});

test("index.html ne charge aucun CDN, police distante ou script inline", () => {
  const html = readFileSync(join(frontRoot, "index.html"), "utf8");
  assert.doesNotMatch(html, /https?:\/\//i, "aucune URL distante dans index.html");
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i, "aucun script inline");
  assert.doesNotMatch(html, /<style\b/i, "aucune balise style inline");
  assert.match(html, /src="\/src\/main\.tsx"/, "point d’entrée React main.tsx");
});

test("si front/dist existe, le bundle compilé est 100 % hors-ligne et sans react-remove-scroll", () => {
  const distDir = join(frontRoot, "dist");
  if (!existsSync(distDir)) return;
  const distHtml = readFileSync(join(distDir, "index.html"), "utf8");
  assert.doesNotMatch(distHtml, /https?:\/\//i, "dist/index.html ne charge aucun CDN");
  const assetsDir = join(distDir, "assets");
  assert.ok(existsSync(assetsDir), "dist/assets présent");
  const assets = readdirSync(assetsDir);
  assert.ok(assets.some((f) => f.endsWith(".css")), "feuille CSS bundlée hors-ligne présente");
  assert.ok(assets.some((f) => f.endsWith(".js")), "bundle JS hors-ligne présent");
  for (const file of assets.filter((f) => /\.(js|css)$/.test(f))) {
    const content = readFileSync(join(assetsDir, file), "utf8");
    assert.doesNotMatch(content, /fonts\.googleapis\.com|cdn\.jsdelivr\.net|unpkg\.com/i, `${file} sans CDN`);
    assert.doesNotMatch(content, /react-remove-scroll-bar/, `${file} sans injecteur de balise <style>`);
  }
});

test("zéro style inline dans les composants TSX et zéro jargon technique banni sur les façades utilisateur", () => {
  const srcRoot = join(frontRoot, "src");
  const allTsx = readdirSync(srcRoot, { recursive: true })
    .map(String)
    .filter((f) => f.endsWith(".tsx"));
  assert.ok(allTsx.length >= 20, "arborescence TSX complète inspectée");

  for (const rel of allTsx) {
    const code = readFileSync(join(srcRoot, rel), "utf8");
    assert.doesNotMatch(code, /\bstyle=\{\{/, `${rel} ne doit jamais utiliser style={{...}} (CSP style-src 'self')`);
  }

  // Ban raw internal jargon from user-facing i18n copy
  const i18nCode = readFileSync(join(srcRoot, "i18n", "index.tsx"), "utf8");
  const bannedFacadeTerms = [
    /\bowned_sources\b/,
    /\bJCS\b/,
    /\bHMAC\b/,
    /\bGuardPort\b/i,
    /\bapproval_v1\b/,
    /\bconnect-permits\b/,
    /\bMode 2\b/i,
    /\bmtls_allowed_identities\b/,
    /\bbearer-only\b/i,
    /\bkill-switch(?:es)?\b/i,
    /\bTenant ceiling\b/i,
    /\bPlafond du tenant\b/i,
    /\/v1\/evaluate/,
  ];
  for (const rx of bannedFacadeTerms) {
    assert.doesNotMatch(i18nCode, rx, `i18n/index.tsx ne doit pas exposer le jargon banni ${rx}`);
  }

  // Ensure OverviewView & SessionsView facades never hardcode raw internal jargon outside i18n
  const overviewViewCode = readFileSync(join(srcRoot, "views", "OverviewView.tsx"), "utf8");
  assert.doesNotMatch(overviewViewCode, /["']GuardPort["']/, "OverviewView ne doit pas coder GuardPort en dur sur la façade utilisateur (utiliser i18n)");
  const sessionsViewCode = readFileSync(join(srcRoot, "views", "SessionsView.tsx"), "utf8");
  assert.doesNotMatch(sessionsViewCode, /GuardPort v1\.1|Relais C14|C14 Relay/, "SessionsView ne doit pas exposer GuardPort v1.1 ou Relais C14 en façade");
  assert.doesNotMatch(sessionsViewCode, />Kill-Switch<|confirmLabel="Kill-Switch"|Activer le Kill-Switch|Activate Kill-Switch/, "SessionsView doit utiliser Arrêt d'urgence / Emergency stop en façade");
});

test("UsersView rafraîchit le tableau après mutation et JournalView attrape les erreurs de pagination", () => {
  const usersView = readFileSync(join(frontRoot, "src/views/UsersView.tsx"), "utf8");
  const handleSave = usersView.split("const handleSave =")[1].split("} catch")[0];
  assert.match(handleSave, /await load\(\)/, "UsersView.handleSave doit attendre load() pour rafraîchir le tableau après mutation");

  const journalView = readFileSync(join(frontRoot, "src/views/JournalView.tsx"), "utf8");
  const loadOlder = journalView.split("const loadOlder =")[1].split("finally {")[0];
  assert.match(loadOlder, /catch\s*\(/, "JournalView.loadOlder doit attraper les erreurs réseau sans unhandled rejection");
});

test("le registre E2E interactive-coverage.json est synchronisé avec les specs Playwright et les sélecteurs réels", () => {
  const coveragePath = join(frontRoot, "e2e", "interactive-coverage.json");
  const coverageMdPath = join(frontRoot, "e2e", "interactive-coverage.md");
  assert.ok(existsSync(coveragePath), "e2e/interactive-coverage.json présent");
  assert.ok(existsSync(coverageMdPath), "e2e/interactive-coverage.md présent");

  const registry = JSON.parse(readFileSync(coveragePath, "utf8"));
  assert.equal(registry.schema_version, 1);
  assert.ok(Array.isArray(registry.controls) && registry.controls.length >= 40, "registre exhaustif (>= 40 contrôles)");

  const srcRoot = join(frontRoot, "src");
  const allSrcText = readdirSync(srcRoot, { recursive: true })
    .map(String)
    .filter((f) => /\.(tsx|ts)$/.test(f))
    .map((f) => readFileSync(join(srcRoot, f), "utf8"))
    .join("\n");

  const helperCode = readFileSync(join(frontRoot, "e2e", "helpers", "live-stack.ts"), "utf8");
  const playwrightCfg = readFileSync(join(frontRoot, "playwright.config.ts"), "utf8");
  assert.match(playwrightCfg, /\btrace:\s*"off"/, "playwright.config.ts doit désactiver trace.zip brut (zéro secret)");
  assert.match(playwrightCfg, /\bscreenshot:\s*"off"/, "playwright.config.ts doit passer par les diagnostics assainis");

  for (const rel of [
    "playwright.config.ts",
    "playwright.demos.config.ts",
    "e2e/04-user-isolation-and-clumsy-user.spec.ts",
    "e2e/demos/helpers/demo-kit.ts",
    "e2e/demos/level-3-complet-enterprise-multi-tenant-persistent.spec.ts",
  ]) {
    const playwrightSource = readFileSync(join(frontRoot, rel), "utf8");
    assert.doesNotMatch(playwrightSource, /\bignoreHTTPSErrors\s*:\s*true\b/, `${rel} ne doit jamais contourner la validation TLS`);
  }

  const specCache = new Map();
  for (const ctrl of registry.controls) {
    const specAbs = join(frontRoot, ctrl.spec);
    assert.ok(existsSync(specAbs), `spec ${ctrl.spec} référencée par ${ctrl.id} existe`);
    if (!specCache.has(ctrl.spec)) {
      specCache.set(ctrl.spec, readFileSync(specAbs, "utf8"));
    }
    const specText = specCache.get(ctrl.spec);
    const match = /\[data-testid="([^"]+)"\]/.exec(ctrl.selector);
    if (match?.[1]) {
      const testId = match[1];
      const prefix = testId.replace(/-(administration|personal|overview|sessions|approvals|egress|journal|memberships|usage|configuration|1h|24h|7d|active|all|destroyed|\d+)$/, "-");
      const foundExact = allSrcText.includes(`"${testId}"`) || allSrcText.includes(`\`${testId}\``);
      const foundDynamic = allSrcText.includes(`\`${prefix}\${`);
      assert.ok(
        foundExact || foundDynamic,
        `sélecteur ${ctrl.selector} (${ctrl.id}) introuvable dans front/src/`,
      );
      const exercisedInSpec =
        specText.includes(testId) ||
        helperCode.includes(testId) ||
        (testId.startsWith("context-enter-") && helperCode.includes("context-enter-${preferredMode}"));
      assert.ok(
        exercisedInSpec,
        `sélecteur ${ctrl.selector} (${ctrl.id}) déclaré dans ${ctrl.spec} mais non référencé dans cette spec ni dans live-stack.ts`,
      );
    }
  }
});

test("EphemeralSandboxesPanel et ephemeral-sandboxes-model respectent le contrat 2026 (0 UUID en façade, preuves d'isolation, 0 pod résiduel)", async () => {
  const model = await import("../src/ephemeral-sandboxes-model.ts");
  const parsed = model.parseEphemeralSandboxList({
    schema_version: "ai-guard.ephemeral-sandboxes.v1",
    enabled: true,
    active_count: 1,
    awaiting_approval_count: 1,
    destroyed_count: 1,
    residual_pods_total: 1,
    items: [
      {
        operation_id: "00000001-0000-4000-8000-000000000101",
        mission_id: "00000002-0000-4000-8000-000000000101",
        workflow: "aifm-rh-sirh-cdr",
        profile: "bootstrap-abc-v1",
        display_status: "AWAITING_APPROVAL",
        raw_state: "suspended_for_approval",
        generation: 2,
        policy_generation: 1,
        isolation: {
          egress_blocked: true,
          egress_policy: "default_deny",
          zero_secret_c14_relay: true,
          non_root_readonly_rootfs: true,
          runtime_class: "gvisor",
          namespace: "ai-guard-workers",
          cluster_id: "homelab-qa",
        },
        residual_pods: 0,
        terminal: false,
        cleanup_confirmed: true,
        resources_absent: true,
        quota_held: false,
        created_at: 1765630000,
        observed_at: 1765630100,
        expires_at: 1765633600,
        job_name: "aifm-job-1",
      },
    ],
  });
  assert.equal(parsed.enabled, true);
  assert.equal(parsed.items.length, 1);
  assert.equal(parsed.items[0].residual_pods, 0);
  const destroyed = { ...parsed.items[0], display_status: "DESTROYED", raw_state: "cancelled", terminal: true };
  assert.equal(model.parseEphemeralSandboxView(destroyed).display_status, "DESTROYED");
  for (const change of [{ resources_absent: false }, { cleanup_confirmed: false }, { residual_pods: 1 }]) {
    assert.throws(() => model.parseEphemeralSandboxView({ ...destroyed, ...change }));
    assert.equal(model.parseEphemeralSandboxView({ ...destroyed, ...change, display_status: "DESTROYING" }).display_status, "DESTROYING");
  }
  assert.equal(
    model.humanEphemeralWorkflowTitle("aifm-rh-sirh-cdr", "fr"),
    "Workflow RH SIRH — Traitement pièces CDR",
  );
  assert.equal(
    model.humanEphemeralWorkflowTitle("aifm-workflow-15-steps", "fr"),
    "Workflow automatisé 15 étapes",
  );
  assert.throws(() => model.ephemeralSandboxUrls.kill("not-a-uuid"));

  const panelSrc = readFileSync(
    join(frontRoot, "src", "components", "EphemeralSandboxesPanel.tsx"),
    "utf8",
  );
  assert.match(panelSrc, /ephemeral-sandboxes-section/);
  assert.match(panelSrc, /ephemeral-isolation-badges/);
  assert.match(panelSrc, /ephemeral-destruction-proof/);
  assert.match(panelSrc, /ephemeral-sandbox-inspection-drawer/);
  assert.match(panelSrc, /ephemeral-sandbox-kill-dialog/);
});

test("UX-13/14/15: stale-while-revalidate SessionsView, context/locale-safe Toast.clear(), and abort unwind grace in HumanApiClient", () => {
  const sessionsSrc = readFileSync(join(frontRoot, "src", "views", "SessionsView.tsx"), "utf8");
  assert.match(sessionsSrc, /hasLoadedOnceRef/);
  assert.match(sessionsSrc, /if \(!hasLoadedOnceRef\.current\)/);

  const toastSrc = readFileSync(join(frontRoot, "src", "ui", "Toast.tsx"), "utf8");
  assert.match(toastSrc, /clear:\s*\(\)\s*=>\s*void/);
  assert.match(toastSrc, /scheduleDismiss\(id,\s*toast\.tone === "error"\s*\?\s*12000\s*:\s*4500\)/);
  assert.match(toastSrc, /onMouseEnter=/);

  const appSrc = readFileSync(join(frontRoot, "src", "App.tsx"), "utf8");
  assert.ok(
    (appSrc.match(/toast\.clear\(\)/g) ?? []).length >= 4,
    "App.tsx must clear toasts on locale switch, context switch, teardownSession, and handleSignOut",
  );

  const apiSrc = readFileSync(join(frontRoot, "src", "human-api.ts"), "utf8");
  assert.match(apiSrc, /#abortUnwindGraceMs\s*=\s*300/);
  assert.match(apiSrc, /#abortTimers/);
});

test("UX-16/17 (Modern Web Guidance): Top-Layer popover=manual Toast + focus restore & inline role=alert inside modal <dialog> wizards", () => {
  const toastSrc = readFileSync(join(frontRoot, "src", "ui", "Toast.tsx"), "utf8");
  assert.match(toastSrc, /popover="manual"/);
  assert.match(toastSrc, /showPopover/);
  assert.match(toastSrc, /priorFocusRef/);

  const cssSrc = readFileSync(join(frontRoot, "src", "styles", "app.css"), "utf8");
  assert.match(cssSrc, /\.ag-toast-region\[popover\]/);
  assert.match(cssSrc, /:popover-open/);

  const egressWiz = readFileSync(join(frontRoot, "src", "components", "EgressPolicyWizardModal.tsx"), "utf8");
  assert.match(egressWiz, /data-testid="egress-wizard-inline-error"/);
  assert.equal(
    (egressWiz.match(/toast\.error\(/g) ?? []).length,
    0,
    "EgressPolicyWizardModal must report modal errors inline (never via toast behind inert <dialog> backdrop)",
  );

  const psWiz = readFileSync(join(frontRoot, "src", "components", "PersistentSessionWizardModal.tsx"), "utf8");
  assert.match(psWiz, /data-testid="ps-wizard-inline-error"/);
  assert.equal(
    (psWiz.match(/toast\.error\(/g) ?? []).length,
    0,
    "PersistentSessionWizardModal must report launch errors inline inside <dialog>",
  );
});

test("UX-18/19 (M74): localized FR modal control errors (audit_unavailable) & canonical OVPT §0 dark palette tokens", async () => {
  const { translateControlMessage } = await import("../src/human-messages.ts");
  const frAuditMsg = translateControlMessage("Persistent session store or audit is unavailable.", "audit_unavailable");
  assert.ok(
    /audit|stockage/i.test(frAuditMsg) && !/^Persistent session store/i.test(frAuditMsg),
    `expected French translation for persistent-session audit outage, got: ${frAuditMsg}`,
  );

  for (const rel of [
    "components/PersistentSessionWizardModal.tsx",
    "components/EgressPolicyWizardModal.tsx",
    "components/ActionSimulatorModal.tsx",
  ]) {
    const src = readFileSync(join(frontRoot, "src", rel), "utf8");
    assert.match(src, /translateControlError/, `${rel} must localize control-plane errors in FR`);
  }

  const cssSrc = readFileSync(join(frontRoot, "src", "styles", "app.css"), "utf8");
  // Light mode canonical OVPT §0
  assert.match(cssSrc, /--bg:\s*#fafaf8;/i);
  assert.match(cssSrc, /--nav-bg:\s*#161714;/i);
  assert.match(cssSrc, /--accent:\s*#e2f471;/i);
  // Dark mode canonical OVPT §0 (warm charcoal #151713 / #1c1f19 / #272b23 / #393a34 / #f2f4eb / #8a8aff)
  const darkBlock = cssSrc.slice(cssSrc.indexOf(':root[data-theme="dark"]'));
  assert.match(darkBlock, /--bg:\s*#151713;/i);
  assert.match(darkBlock, /--surface:\s*#1c1f19;/i);
  assert.match(darkBlock, /--bg-subtle:\s*#272b23;/i);
  assert.match(darkBlock, /--border:\s*#393a34;/i);
  assert.match(darkBlock, /--ink:\s*#f2f4eb;/i);
  assert.match(darkBlock, /--focus-ring:\s*#8a8aff;/i);
});

test("P2-CONC-01 (M159): App.tsx clears stale context cards immediately on invalidation and cleanly reloads identity without auto-select", () => {
  const appSrc = readFileSync(join(frontRoot, "src", "App.tsx"), "utf8");
  assert.match(appSrc, /reloadingIdentityOnInvalidation/);
  assert.match(appSrc, /setIdentity\(\(prev\) => \(prev \? \{ \.\.\.prev, contexts: \[\] \} : prev\)\)/);
  assert.match(appSrc, /!client\.readBudgetStopped/);
  assert.match(appSrc, /client\s*\.\s*identity\(\)/);
});
