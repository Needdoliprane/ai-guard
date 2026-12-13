import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  sanitizeCsvCell,
  sanitizeMarkdownCell,
  formatAuditEventsCsv,
  formatAuditEventsMarkdown,
} from "../src/export-format.ts";

const FRONT_ROOT = resolve(import.meta.dirname, "..");

function extractLocaleKeys(source, locale) {
  const startMarker = `  ${locale}: {`;
  const startIdx = source.indexOf(startMarker);
  assert.notEqual(startIdx, -1, `Locale block "${locale}" not found in i18n/index.tsx`);
  let depth = 0;
  let endIdx = -1;
  for (let i = startIdx + startMarker.length - 1; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        endIdx = i;
        break;
      }
    }
  }
  assert.notEqual(endIdx, -1, `Closing brace not found for locale "${locale}"`);
  const block = source.slice(startIdx, endIdx + 1);
  const keys = new Map();
  for (const m of block.matchAll(/^\s{4}([a-zA-Z0-9_]+)\s*:\s*"((?:[^"\\]|\\.)*)"\s*,?$/gm)) {
    keys.set(m[1], m[2]);
  }
  return keys;
}

test("M52 i18n: strict 100% key parity and non-empty strings between FR and EN dictionaries", () => {
  const raw = readFileSync(resolve(FRONT_ROOT, "src/i18n/index.tsx"), "utf8");
  const fr = extractLocaleKeys(raw, "fr");
  const en = extractLocaleKeys(raw, "en");

  assert.ok(fr.size >= 100, `Expected >= 100 FR keys, found ${fr.size}`);
  const missingInEn = [...fr.keys()].filter((k) => !en.has(k));
  const missingInFr = [...en.keys()].filter((k) => !fr.has(k));
  assert.deepEqual(missingInEn, [], `Keys present in FR but missing in EN: ${missingInEn.join(", ")}`);
  assert.deepEqual(missingInFr, [], `Keys present in EN but missing in FR: ${missingInFr.join(", ")}`);

  for (const [k, v] of fr) {
    assert.ok(v.trim().length > 0, `FR key "${k}" must not be empty`);
  }
  for (const [k, v] of en) {
    assert.ok(v.trim().length > 0, `EN key "${k}" must not be empty`);
  }
});

test("M52 OWASP export matrix: neutralizes all formula prefixes, bidi controls, HTML & secret leaks", () => {
  const formulaPayloads = [
    "=CMD|' /C calc'!A0",
    "+1+1",
    "-2+3+cmd|' /C calc'!A0",
    "@SUM(1+1)*cmd|' /C calc'!A0",
    "   =HYPERLINK(\"https://evil.example\")",
    "\t=1+1",
    "\r=1+1",
  ];
  for (const payload of formulaPayloads) {
    const csv = sanitizeCsvCell(payload);
    assert.ok(csv.startsWith("\"'"), `CSV cell must neutralize formula prefix for ${JSON.stringify(payload)}: got ${csv}`);
  }

  const bidiVectors = [
    "user\u202eadmin",
    "normal\u2066hidden\u2069text",
    "\u200fright-to-left",
    "\u061carabic-mark",
  ];
  for (const vec of bidiVectors) {
    const csv = sanitizeCsvCell(vec);
    const md = sanitizeMarkdownCell(vec);
    assert.ok(!/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(csv), `CSV leaked bidi for ${vec}`);
    assert.ok(!/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(md), `MD leaked bidi for ${vec}`);
  }

  const secretVectors = [
    "Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig",
    "leaked sk-proj-1234567890abcdef",
    "github ghp_1234567890abcdef123456",
    "-----BEGIN RSA PRIVATE KEY-----",
  ];
  for (const sec of secretVectors) {
    const csv = sanitizeCsvCell(sec);
    const md = sanitizeMarkdownCell(sec);
    assert.ok(csv.includes("[REDACTED]"), `CSV failed to redact secret: ${csv}`);
    assert.ok(md.includes("[REDACTED]"), `MD failed to redact secret: ${md}`);
  }

  const mdEscaped = sanitizeMarkdownCell("<script>alert(1)</script> | `cmd`");
  assert.ok(!mdEscaped.includes("<script>"));
  assert.ok(mdEscaped.includes("&lt;script&gt;"));
  assert.ok(mdEscaped.includes("\\|"));
  assert.ok(mdEscaped.includes("\\`"));

  // Full event export formatting sanity (FR & EN)
  const sampleEvents = [
    {
      sequence: "1",
      metadata: {
        received_at: "2026-12-13T21:00:00Z",
        kind: "egress_policy_replaced",
        actor_display_name: "=CMD|' /C calc'!A0 \u202e sk-proj-1234567890abcdef",
        resource: "tenant:entreprise-a",
        resource_display_name: "Astérive | `prod`",
        provenance: "observed",
        decision: "allow",
        source: "control_gateway",
      },
    },
  ];
  for (const locale of ["fr", "en"]) {
    const csvOut = formatAuditEventsCsv(sampleEvents, locale);
    const mdOut = formatAuditEventsMarkdown(sampleEvents, {
      locale,
      workspaceName: "Entreprise A (Astérive)",
      exportedAtIso: "2026-12-13T21:00:00Z",
    });
    assert.ok(!csvOut.includes("sk-proj-1234567890abcdef"));
    assert.ok(!mdOut.includes("sk-proj-1234567890abcdef"));
    assert.ok(!csvOut.includes("\u202e"));
    assert.ok(!mdOut.includes("\u202e"));
  }
});

test("M52 double-click guards: critical mutation modals enforce synchronous useRef re-entry locks", () => {
  const psModal = readFileSync(resolve(FRONT_ROOT, "src/components/PersistentSessionWizardModal.tsx"), "utf8");
  assert.match(psModal, /launchingRef\s*=\s*useRef\(false\)/, "PersistentSessionWizardModal must use synchronous launchingRef");
  assert.match(psModal, /if\s*\(launchingRef\.current\b/, "PersistentSessionWizardModal must guard synchronous re-entry");
  assert.match(psModal, /launchingRef\.current\s*=\s*true;/, "PersistentSessionWizardModal must set lock synchronously");

  const egModal = readFileSync(resolve(FRONT_ROOT, "src/components/EgressPolicyWizardModal.tsx"), "utf8");
  assert.match(egModal, /committingRef\s*=\s*useRef\(false\)/, "EgressPolicyWizardModal must use synchronous committingRef");
  assert.match(egModal, /if\s*\(committingRef\.current\b/, "EgressPolicyWizardModal must guard synchronous re-entry");
  assert.match(egModal, /committingRef\.current\s*=\s*true;/, "EgressPolicyWizardModal must set lock synchronously");
});

test("M52 EphemeralSandboxesPanel: animated 6-stage stepper uses pure Tailwind classes with zero inline style", () => {
  const panel = readFileSync(resolve(FRONT_ROOT, "src/components/EphemeralSandboxesPanel.tsx"), "utf8");
  assert.match(panel, /transition-all\s+duration-500\s+ease-out/, "Stepper progress bar must animate smoothly");
  assert.match(panel, /role="progressbar"/, "Stepper progress bar must expose ARIA progressbar role");
  assert.ok(!/\bstyle=\{\{/.test(panel), "EphemeralSandboxesPanel must have zero inline styles");
});
