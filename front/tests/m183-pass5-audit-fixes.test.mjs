import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import {
  validateEgressTargetInput,
  parseAndValidateBulkDestinations,
} from "../src/egress-input-validation.ts";
import {
  workspaceStopAvailable,
  dataWorkspaceKillSwitchAvailable,
} from "../src/delegation-model.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const FRONT_ROOT = join(__dirname, "..");

test("AUD-P5-AIGUARD-019: Pass 5 E2E specs contain ZERO silent isVisible().catch and ZERO test.skip", () => {
  const pass5Dir = join(FRONT_ROOT, "e2e", "pass5");
  const specs = readdirSync(pass5Dir).filter((f) => f.endsWith(".spec.ts"));
  assert.ok(specs.length >= 8, `expected >= 8 Pass 5 specs, found ${specs.length}`);
  for (const file of specs) {
    const content = readFileSync(join(pass5Dir, file), "utf8");
    assert.equal(
      /isVisible\(\)\.catch/.test(content),
      false,
      `${file} must not contain silent isVisible().catch(...)`,
    );
    assert.equal(
      /\btest\.(skip|fixme)\b/.test(content),
      false,
      `${file} must not contain test.skip or test.fixme`,
    );
  }
});

test("AUD-P5-AIGUARD-023: RFC 4291 IPv6 validation, BiDi/XSS rejection, and bulk import SSRF blocking", () => {
  // Invalid IPv6 must be rejected
  for (const invalidV6 of ["1:2:3", "1::2:3:4:5:6:7:8", "1::2::3", "gggg::1", "2001:db8::/129"]) {
    const res = validateEgressTargetInput(invalidV6, "fr");
    assert.equal(res.valid, false, `invalid IPv6 ${invalidV6} must fail`);
  }
  // BiDi control characters must be rejected
  for (const bidi of ["evil\u202Etxt.com", "good\u200B.example.com", "test\u2066.com"]) {
    assert.equal(validateEgressTargetInput(bidi, "fr").valid, false, "BiDi target must fail");
    assert.equal(validateEgressTargetInput(bidi, "en").valid, false, "BiDi target must fail EN");
  }
  // With blockNonPublicTargets=true (used by Policy Wizard & bulk import), SSRF/internal targets fail
  for (const blocked of [
    "127.0.0.1",
    "169.254.169.254",
    "10.0.0.5",
    "192.168.1.10",
    "::1",
    "fc00::1",
    "fe80::1",
    "localhost",
    "kubernetes.default.svc.cluster.local",
    "gateway.ai-guard.svc.cluster.local",
    "service.internal",
    "host.home.arpa",
  ]) {
    const res = validateEgressTargetInput(blocked, "fr", { blockNonPublicTargets: true });
    assert.equal(res.valid, false, `non-public/SSRF target ${blocked} must be rejected in policy wizard`);
  }
  // Public FQDNs and IPv6 remain allowed
  for (const ok of ["api.github.com", "2001:4860:4860::8888", "[2001:4860:4860::8888]"]) {
    const res = validateEgressTargetInput(ok, "fr", { blockNonPublicTargets: true });
    assert.equal(res.valid, true, `public target ${ok} must pass: ${res.valid ? "" : res.message}`);
  }
  // Bulk import MUST reject ::1, 127.0.0.1, <script>, BiDi, and preserve valid entries without corrupting IPv6
  const bulk = parseAndValidateBulkDestinations(
    [
      "api.github.com:443",
      "::1",
      "127.0.0.1",
      "kubernetes.default.svc.cluster.local:443",
      "<script>alert(1)</script>",
      "evil\u202Etxt.com",
      "[2001:4860:4860::8888]:443",
    ].join("\n"),
    "fr",
  );
  assert.equal(bulk.valid.length, 2, `expected 2 valid bulk entries, got ${JSON.stringify(bulk)}`);
  assert.equal(bulk.valid[0].host, "api.github.com");
  assert.equal(bulk.valid[0].port, 443);
  assert.equal(bulk.valid[1].host, "2001:4860:4860::8888");
  assert.equal(bulk.valid[1].port, 443);
  assert.equal(bulk.rejected.length, 5, `expected 5 rejected bulk entries, got ${JSON.stringify(bulk.rejected)}`);
});

test("AUD-P5-AIGUARD-022: RBAC helpers hide stop/kill-switch controls for read-only viewer contexts", () => {
  const viewerCtx = {
    mode: "personal",
    capabilities: ["read_metadata"],
    operations: [],
  };
  const adminCtx = {
    mode: "administration",
    capabilities: ["read_metadata", "stop_session"],
    operations: [],
  };
  const operatorPersonalCtx = {
    mode: "personal",
    capabilities: ["read_metadata", "stop_session"],
    operations: [],
  };
  assert.equal(workspaceStopAvailable(viewerCtx), false);
  assert.equal(dataWorkspaceKillSwitchAvailable(viewerCtx), false);
  assert.equal(workspaceStopAvailable(operatorPersonalCtx), true);
  assert.equal(dataWorkspaceKillSwitchAvailable(operatorPersonalCtx), false);
  assert.equal(workspaceStopAvailable(adminCtx), true);
  assert.equal(dataWorkspaceKillSwitchAvailable(adminCtx), true);
});

test("AUD-P5-AIGUARD-015/016/021/026/028: structural guards for context keying, zero fake toast, useRef locks, hash locale, and mobile SVG guard", () => {
  const appSrc = readFileSync(join(FRONT_ROOT, "src", "App.tsx"), "utf8");
  assert.ok(
    appSrc.includes("window.history.replaceState"),
    "AUD-P5-AIGUARD-026: App.tsx must use history.replaceState on pushHistory=false",
  );
  const keyMatches = appSrc.match(/key=\{JSON\.stringify\(\[context\.id, context\.authorization_version\]\)\}/g) || [];
  assert.ok(
    keyMatches.length >= 9,
    `AUD-P5-AIGUARD-015: expected >= 9 context-keyed views in App.tsx, found ${keyMatches.length}`,
  );

  const i18nSrc = readFileSync(join(FRONT_ROOT, "src", "i18n", "index.tsx"), "utf8");
  assert.equal(
    /localStorage|sessionStorage/.test(i18nSrc),
    false,
    "i18n must preserve zero-browser-storage invariant while persisting locale in URL hash",
  );
  assert.ok(
    i18nSrc.includes("lang="),
    "AUD-P5-AIGUARD-026: i18n must persist locale in URL hash across F5",
  );

  const egressSrc = readFileSync(join(FRONT_ROOT, "src", "views", "EgressView.tsx"), "utf8");
  assert.equal(
    egressSrc.includes("setDismissedPendingIds"),
    false,
    "AUD-P5-AIGUARD-016: fake local setDismissedPendingIds state must be completely removed",
  );
  assert.ok(
    egressSrc.includes("keepEgressAttemptDenied"),
    "AUD-P5-AIGUARD-016: keep-denied must call audited backend endpoint",
  );
  assert.ok(
    egressSrc.includes("mutatingRef") && egressSrc.includes("keepDeniedInFlightRef"),
    "AUD-P5-AIGUARD-021: EgressView must guard mutations with synchronous useRef locks",
  );

  const usersSrc = readFileSync(join(FRONT_ROOT, "src", "views", "UsersView.tsx"), "utf8");
  assert.ok(
    usersSrc.includes("savingRef"),
    "AUD-P5-AIGUARD-021: UsersView must guard handleSave with synchronous useRef lock",
  );

  const sessionsSrc = readFileSync(join(FRONT_ROOT, "src", "views", "SessionsView.tsx"), "utf8");
  assert.ok(
    sessionsSrc.includes("issuePersistentWorkspaceUiTicket"),
    "AUD-P5-AIGUARD-015: SessionsView must open workspace UI via authenticated ui-ticket exchange",
  );
  assert.ok(
    sessionsSrc.includes("grid-cols-1") && sessionsSrc.includes("sm:grid-cols-5"),
    "AUD-P5-AIGUARD-026: SessionsView stepper must collapse cleanly on mobile",
  );
  assert.ok(
    sessionsSrc.includes("dwsKillBusyRef") &&
      sessionsSrc.includes("psBusyRef") &&
      sessionsSrc.includes("stoppingRef"),
    "AUD-P5-AIGUARD-021: SessionsView must guard destructive mutations with synchronous useRef locks",
  );

  const loginSrc = readFileSync(join(FRONT_ROOT, "src", "views", "LoginView.tsx"), "utf8");
  assert.ok(
    loginSrc.includes("overflow-x-hidden") || loginSrc.includes("overflow-hidden"),
    "AUD-P5-AIGUARD-028: LoginView must constrain SVG width on 390px mobile viewport",
  );
});
