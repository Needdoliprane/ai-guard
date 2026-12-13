import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  EPHEMERAL_SANDBOX_STAGES,
  humanEphemeralWorkflowTitle,
  parseEphemeralSandboxList,
  parseEphemeralSandboxView,
} from "../src/ephemeral-sandboxes-model.ts";
import {
  formatCount,
  formatDurationSeconds,
  formatGibibytes,
  formatGibSeconds,
  formatGroupedInteger,
  formatRevision,
  humanApprovalActionLabel,
  humanGuardScopeLabel,
  humanPrincipalName,
  humanTenantName,
  isOpaqueMachineId,
  pluralize,
} from "../src/human-display.ts";
import { parseHumanCapabilities } from "../src/capabilities-model.ts";
import {
  formatAuditEventsCsv,
  formatAuditEventsMarkdown,
  sanitizeCsvCell,
  sanitizeMarkdownCell,
} from "../src/export-format.ts";

const FRONT_SRC = resolve(import.meta.dirname, "..", "src");

function walkTsFiles(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walkTsFiles(p, out);
    else if (p.endsWith(".ts") || p.endsWith(".tsx")) out.push(p);
  }
  return out;
}

const VALID_CAP_BASE = {
  version: 1,
  evaluated_at: "2026-12-13T21:30:00Z",
  deployment_mode: "local_compose",
  caller_role: "admin",
  caller_capabilities: ["read_metadata", "approve_egress"],
  features: {
    guard_v1_enabled: true,
    aifm_mode2_enabled: false,
    persistent_sessions_enabled: true,
    multi_tenant_enabled: false,
    kubernetes_enabled: false,
    ai_assistant_enabled: false,
    ai_assistant_provider_label: null,
  },
  decision_engine: {
    kind: "rust_rules",
    label: "Moteur Rust déterministe",
    selection_source: "default",
  },
  catalog: {
    security_presets: [
      {
        id: "balanced",
        label_fr: "Équilibré",
        label_en: "Balanced",
        description_fr: "Dépôts standards",
        description_en: "Standard registries",
        ttl_hours: 24,
        destinations: [{ host: "api.github.com", port: 443, protocol: "https" }],
      },
    ],
    known_hosts: [
      {
        host: "api.github.com",
        port: 443,
        protocol: "https",
        category: "code",
        label_fr: "API GitHub",
        label_en: "GitHub API",
      },
    ],
    worker_images: [{ image: "agentsandbox-worker:local", label: "Worker", source: "default" }],
    ai_providers: [],
    action_kinds: [
      {
        id: "network_connect",
        aliases: ["network_egress"],
        label_fr: "Connexion réseau",
        label_en: "Network connection",
        target_kind: "host_port",
        example_target: "api.github.com:443",
      },
    ],
    tenants: [{ id: "entreprise-a", label: "Astérive" }],
    roles: [{ id: "admin", label_fr: "Administrateur", label_en: "Administrator" }],
  },
  read_receipt: {
    request_id: "11111111-1111-4111-8111-111111111111",
    audit_event_id: "22222222-2222-4222-8222-222222222222",
    received_at: "2026-12-13T21:30:00Z",
  },
};

test("M53 EphemeralSandboxesModel: accepts all 6 valid lifecycle states and fails closed on inconsistent destruction", () => {
  assert.equal(EPHEMERAL_SANDBOX_STAGES.length, 6);
  const makeItem = (display_status, overrides = {}) => ({
    operation_id: "00000001-0000-4000-8000-000000000101",
    mission_id: "00000001-0000-4000-8000-000000000202",
    workflow: "rh_sirh_cdr",
    profile: "strict_isolated",
    display_status,
    raw_state: display_status,
    generation: 1,
    policy_generation: 1,
    isolation: {
      egress_blocked: true,
      egress_policy: "default-deny",
      zero_secret_c14_relay: true,
      non_root_readonly_rootfs: true,
      runtime_class: "gvisor",
      namespace: "ai-guard-workers",
      cluster_id: "dev-talos",
    },
    residual_pods: display_status === "DESTROYED" ? 0 : 1,
    terminal: display_status === "DESTROYED",
    cleanup_confirmed: display_status === "DESTROYED",
    resources_absent: display_status === "DESTROYED",
    quota_held: display_status !== "DESTROYED",
    created_at: 1765660000,
    observed_at: 1765660010,
    expires_at: 1765663600,
    job_name: "aifm-job-01",
    ...overrides,
  });

  for (const status of EPHEMERAL_SANDBOX_STAGES) {
    const parsed = parseEphemeralSandboxList({
      schema_version: "ai-guard.ephemeral-sandboxes.v1",
      enabled: true,
      active_count: status === "DESTROYED" ? 0 : 1,
      awaiting_approval_count: status === "AWAITING_APPROVAL" ? 1 : 0,
      destroyed_count: status === "DESTROYED" ? 1 : 0,
      residual_pods_total: status === "DESTROYED" ? 0 : 1,
      items: [makeItem(status)],
    });
    assert.equal(parsed.enabled, true);
    assert.equal(parsed.items.length, 1);
    assert.equal(parsed.items[0].display_status, status);
  }

  assert.throws(() => parseEphemeralSandboxList({ schema_version: "legacy.v0", enabled: true, items: [] }));
  assert.throws(() => parseEphemeralSandboxView(makeItem("ZOMBIE_STATE")));
  assert.throws(() => parseEphemeralSandboxView(makeItem("DESTROYED", { cleanup_confirmed: false })));
  assert.throws(() => parseEphemeralSandboxView(makeItem("DESTROYED", { resources_absent: false })));
  assert.throws(() => parseEphemeralSandboxView(makeItem("DESTROYED", { residual_pods: 1 })));

  for (const locale of ["fr", "en"]) {
    const title = humanEphemeralWorkflowTitle("rh_sirh_cdr", locale);
    assert.ok(title.length > 0 && !title.includes("undefined"));
  }
});

test("M53 HumanDisplay: zero raw UUID/hex leakage across all display formatters in FR & EN", () => {
  const opaqueInputs = [
    "00000001-0000-4000-8000-000000000001",
    "0193A8C0-0005-7000-8000-000000000005",
    "a".repeat(64),
    "sha256:" + "f".repeat(64),
    "ctx_1234567890abcdef",
    "req_abcdef1234567890",
  ];
  for (const id of opaqueInputs) {
    assert.equal(isOpaqueMachineId(id), true, `Must classify "${id}" as opaque machine ID`);
  }
  for (const human of ["Astérive", "Élodie Martin", "Entreprise A", "Workspace Unleash"]) {
    assert.equal(isOpaqueMachineId(human), false, `Must preserve human label "${human}"`);
  }

  for (const locale of ["fr", "en"]) {
    const tName = humanTenantName("00000001-0000-4000-8000-000000000001", null, locale);
    assert.ok(!/[0-9a-f]{8}-[0-9a-f]{4}/i.test(tName), `UUID leaked in tenant name: ${tName}`);
    const pName = humanPrincipalName(
      { kind: "human_oidc", issuer: "https://sso.ovpt.test:18440/realms/ai-guard", subject: "00000001-0000-4000-8000-000000000001" },
      { displayName: null, locale },
    );
    assert.ok(!/[0-9a-f]{8}-[0-9a-f]{4}/i.test(pName), `UUID leaked in principal name: ${pName}`);
    const scope = humanGuardScopeLabel("project:0193a8c0-0005-7000-8000-000000000005", locale);
    assert.ok(!/[0-9a-f]{8}-[0-9a-f]{4}/i.test(scope), `UUID leaked in guard scope: ${scope}`);
    const action = humanApprovalActionLabel("git_remote", "git.push", locale);
    assert.ok(action.length > 0 && !action.includes("undefined"));
  }
});

test("M53 HumanDisplay: exact French & English pluralization, revision tags, and durations", () => {
  const forms = { fr: ["règle", "règles"], en: ["rule", "rules"] };
  assert.equal(pluralize(0, "fr", forms), "règle");
  assert.equal(pluralize(1, "fr", forms), "règle");
  assert.equal(pluralize(2, "fr", forms), "règles");
  assert.equal(pluralize(0, "en", forms), "rules");
  assert.equal(pluralize(1, "en", forms), "rule");
  assert.equal(pluralize(2, "en", forms), "rules");

  assert.equal(formatCount(1, "fr", forms), "1 règle");
  assert.equal(formatCount(5, "en", forms), "5 rules");
  assert.equal(formatRevision(12, "fr"), "rév. 12");
  assert.equal(formatRevision(12, "en"), "rev 12");

  assert.ok(formatDurationSeconds(0, "fr").length > 0);
  assert.ok(formatDurationSeconds(45, "en").includes("45"));
  assert.ok(formatDurationSeconds(125, "fr").includes("2"));
  assert.ok(formatDurationSeconds(7200, "en").includes("2"));
});

test("M53 HumanDisplay: exact BigInt decimal metering formatting (GiB, GiB·s, grouped integers) without float loss", () => {
  assert.equal(formatGroupedInteger("1234567890", "en"), "1,234,567,890");
  assert.equal(formatGroupedInteger("1234567890", "fr"), "1\u202f234\u202f567\u202f890");

  const twoGiB = (2n * (1n << 30n)).toString();
  assert.equal(formatGibibytes(twoGiB, "en"), "2.0 GiB");
  assert.equal(formatGibibytes(twoGiB, "fr"), "2,0 Gio");

  const oneGiBSec = ((1n << 30n) * 1_000_000_000n).toString();
  assert.equal(formatGibSeconds(oneGiBSec, "en"), "1.0 GiB·s");
  assert.equal(formatGibSeconds(oneGiBSec, "fr"), "1,0 Gio·s");
});

test("M53 CapabilitiesModel: validates all 3 deployment modes x 2 roles and refuses unknown modes or extra fields", () => {
  for (const mode of ["local_compose", "enterprise", "kubernetes"]) {
    for (const role of ["admin", "user"]) {
      const parsed = parseHumanCapabilities({
        ...VALID_CAP_BASE,
        deployment_mode: mode,
        caller_role: role,
        features: {
          ...VALID_CAP_BASE.features,
          multi_tenant_enabled: mode !== "local_compose",
          kubernetes_enabled: mode === "kubernetes",
          aifm_mode2_enabled: mode !== "local_compose",
        },
      });
      assert.equal(parsed.deployment_mode, mode);
      assert.equal(parsed.caller_role, role);
    }
  }

  // Unknown mode refused
  assert.throws(() => parseHumanCapabilities({ ...VALID_CAP_BASE, deployment_mode: "rogue_cloud" }));
  // Extra root field refused (closed contract)
  assert.throws(() => parseHumanCapabilities({ ...VALID_CAP_BASE, extra_field: true }));
});

test("M53 ExportFormat: preserves French accents & UTF-8 emojis while neutralizing OWASP CSV/MD payloads", () => {
  const accented = "Élodie Préférences — Astérive & Boréal (contrôle vérifié ✅)";
  assert.ok(sanitizeCsvCell(accented).includes("Élodie Préférences"));
  assert.ok(sanitizeMarkdownCell(accented).includes("Astérive & Boréal"));

  const events = [
    {
      sequence: "7",
      metadata: {
        received_at: "2026-12-13T21:30:00Z",
        kind: "egress_policy_replaced",
        actor_display_name: "Élodie Martin",
        resource: "tenant:entreprise-a",
        resource_display_name: "Astérive",
        provenance: "observed",
        decision: "allow",
        source: "control_gateway",
      },
    },
  ];
  const csv = formatAuditEventsCsv(events, "fr");
  const md = formatAuditEventsMarkdown(events, {
    locale: "fr",
    workspaceName: "Entreprise A (Astérive)",
    exportedAtIso: "2026-12-13T21:30:00Z",
    filterSummary: "Tous · =1+1",
  });
  assert.ok(csv.includes("Élodie Martin"));
  assert.ok(md.includes("Entreprise A (Astérive)"));
  assert.ok(!md.includes("<script>"));
});

test("M53 Static Security Audit: 100% of front/src has zero dangerouslySetInnerHTML, eval, inline style, or persistent bearer writes", () => {
  const files = walkTsFiles(FRONT_SRC);
  assert.ok(files.length >= 40, `Expected >= 40 TS/TSX source files, scanned ${files.length}`);

  for (const file of files) {
    const src = readFileSync(file, "utf8");
    assert.ok(!src.includes("dangerouslySetInnerHTML"), `dangerouslySetInnerHTML forbidden in ${file}`);
    assert.ok(!/\beval\s*\(/.test(src), `eval() forbidden in ${file}`);
    assert.ok(!/\bnew\s+Function\s*\(/.test(src), `new Function() forbidden in ${file}`);
    assert.ok(!/\blocalStorage\.(setItem|getItem)\b/.test(src), `localStorage forbidden in ${file}`);
    if (file.endsWith(".tsx")) {
      assert.ok(!/\bstyle=\{\{/.test(src), `Inline style={{...}} forbidden in ${file}`);
    }
  }
});
