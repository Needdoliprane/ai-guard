import assert from "node:assert/strict";
import { test } from "node:test";
import {
  formatAuditEventsCsv,
  formatAuditEventsMarkdown,
  sanitizeCsvCell,
  sanitizeMarkdownCell,
} from "../src/export-format.ts";
import { stripBidiControls } from "../src/human-display.ts";

test("sanitizeCsvCell et stripBidiControls neutralisent injections tableur et contrôles Unicode bidi (RT-05)", () => {
  assert.equal(sanitizeCsvCell("=CMD|' /C calc'!A0"), "\"'=CMD|' /C calc'!A0\"");
  assert.equal(sanitizeCsvCell("+1+1"), "\"'+1+1\"");
  assert.equal(sanitizeCsvCell("-2+3"), "\"'-2+3\"");
  assert.equal(sanitizeCsvCell("@SUM(1+1)"), "\"'@SUM(1+1)\"");
  assert.equal(sanitizeCsvCell("  =HYPERLINK(\"evil\")"), "\"'=HYPERLINK(\"\"evil\"\")\"");
  assert.equal(sanitizeCsvCell("Normal, \"quoted\" text"), "\"Normal, \"\"quoted\"\" text\"");
  assert.equal(sanitizeCsvCell("Bearer superSecretToken123456"), "\"[REDACTED]\"");
  assert.equal(sanitizeCsvCell("valid\u202Egpj.exe\u202C"), "\"validgpj.exe\"");
  assert.equal(stripBidiControls("ok\u202Eevil\u2066iso\u2069\u200F"), "okeviliso");
});

test("sanitizeMarkdownCell neutralise pipes, backticks, backslashes, chevrons HTML, bidi et secrets", () => {
  assert.equal(sanitizeMarkdownCell("<script>alert(1)</script>|`x`"), "&lt;script&gt;alert(1)&lt;/script&gt;\\|\\`x\\`");
  assert.equal(sanitizeMarkdownCell("a\\|b\\`c\\d"), "a\\\\\\|b\\\\\\`c\\\\d");
  assert.equal(sanitizeMarkdownCell("token sk-1234567890abcdef"), "token [REDACTED]");
  assert.equal(sanitizeMarkdownCell("reason \u202Espoof\u202C"), "reason spoof");
});

test("formatAuditEventsCsv et formatAuditEventsMarkdown produisent des exports propres FR/EN sans jargon", () => {
  const sampleEvents = [
    {
      metadata: {
        id: "11111111-1111-4111-8111-111111111111",
        received_at: "2026-12-09T23:00:00Z",
        kind: "control.guard_v1.evaluate",
        source: "guard_v1",
        provenance: "observed",
        decision: "allow",
        actor_display_name: "=admin",
        resource: { kind: "session", resource_id: "22222222-2222-4222-8222-222222222222" },
        resource_display_name: "Revue | <PR>",
      },
      content: null,
    },
  ];

  const csvFr = formatAuditEventsCsv(sampleEvents, "fr");
  assert.match(csvFr, /"Date \(UTC\)","Événement","Acteur"/);
  assert.match(csvFr, /"Évaluation de sécurité"/);
  assert.match(csvFr, /"'=admin"/, "CSV formula actor neutralized");
  assert.doesNotMatch(csvFr, /GuardPort|kill-switch/i);

  const mdEn = formatAuditEventsMarkdown(sampleEvents, {
    locale: "en",
    workspaceName: "OVPT Demo",
    exportedAtIso: "2026-12-09T23:05:00Z",
    filterSummary: "decision: allow",
  });
  assert.match(mdEn, /# Activity Log — ai-guard/);
  assert.match(mdEn, /Security evaluation/);
  assert.match(mdEn, /Revue \\\| &lt;PR&gt;/);
  assert.doesNotMatch(mdEn, /GuardPort|kill-switch/i);
});
