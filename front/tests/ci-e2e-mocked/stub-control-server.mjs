// Deterministic in-memory stub HTTP server for @ci-hermetic Playwright E2E tests.
// Serves built `front/dist` assets + contract-valid `/api/v1/*` and `/auth/oidc/status` JSON
// strictly on loopback `127.0.0.1:0` (zero external infra, zero network egress).
import { createServer } from "node:http";
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const FRONT_ROOT = fileURLToPath(new URL("../../", import.meta.url));
const DIST_DIR = resolve(FRONT_ROOT, "dist");

const UUID_1 = "11111111-1111-4111-8111-111111111111";
const UUID_2 = "22222222-2222-4222-8222-222222222222";
const UUID_3 = "33333333-3333-4333-8333-333333333333";
const UUID_4 = "44444444-4444-4444-8444-444444444444";
const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);
const CTX_ADMIN = "c".repeat(64);
const CTX_PERSONAL = "d".repeat(64);
const VALID_TOKEN = "aigh1_" + "f".repeat(64);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

const OPERATION_ORDER = [
  "resources_read", "events_read_metadata", "events_read_content", "events_export", "events_stream",
  "journal_trends_read", "summary_read", "brokers_read", "workers_read", "quota_read", "usage_read",
  "memberships_read", "configuration_read", "memberships_manage", "grants_manage", "launch_approve",
  "session_launch_prepare", "session_launch", "session_message_send", "session_messages_read",
  "session_attribution_read", "egress_policies_read", "egress_attempts_read", "egress_grants_read",
  "egress_coverage_read", "egress_summary_read", "egress_grant_approve", "egress_grant_revoke",
];

function buildCatalogue(entries) {
  return OPERATION_ORDER.map((operation) => {
    const [permission = "not_granted", scope = null, availability = "available"] = entries[operation] ?? [];
    return { operation, permission, ...(scope ? { scope } : {}), availability };
  });
}

function nowIso() {
  return new Date().toISOString();
}

function receipt() {
  return { request_id: UUID_1, audit_event_id: UUID_2, received_at: nowIso() };
}

function readJsonBody(req) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (chunks.length === 0) return resolveBody({});
      try {
        resolveBody(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch (e) {
        rejectBody(e);
      }
    });
    req.on("error", rejectBody);
  });
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
  });
  res.end(body);
}

export async function startStubControlServer() {
  if (!existsSync(join(DIST_DIR, "index.html"))) {
    throw new Error(`Missing built frontend at ${DIST_DIR}. Run 'npm run build' first.`);
  }

  const pkg = JSON.parse(readFileSync(join(FRONT_ROOT, "package.json"), "utf8"));
  const appVersion = String(pkg.version || "1.0.0");
  const buildRev = "e".repeat(40);
  const expiresIso = new Date(Date.now() + 3600_000).toISOString();
  const baseTime = new Date(Date.now() - 120_000).toISOString();

  // Stateful in-memory fixtures mutated by approve/deny actions so reload persistence is real.
  const state = {
    approvals: [
      {
        approval_id: "appr-hermetic-001",
        evaluation_id: "eval-hermetic-001",
        action_label: "Exécution git push",
        action_summary: "Action git_remote (git.push) push to origin/release",
        requester_display_name: "Claire Moreau",
        target_scope_label: "project:asterive-core|scope_rev:1",
        reason_code: "policy_requires_human_approval",
        reason_message: "Validation opérateur requise avant publication distante",
        policy_version: "v2026.12",
        status: "pending",
        requested_at: baseTime,
        expires_at: expiresIso,
        intent_digest: SHA_A,
        audit_hash: SHA_B,
        can_decide: true,
      },
    ],
    egressPolicies: [
      {
        policy_id: "tenant:asterive:r1",
        session_id: UUID_3,
        session_label: "Session Astérive CI",
        owner_display_name: "Claire Moreau",
        revision: "1",
        status: "active",
        default_action: "deny",
        destinations: [{ host: "api.github.com", port: 443, protocol: "https" }],
        updated_at: baseTime,
        expires_at: expiresIso,
        can_manage: true,
      },
    ],
    decisionRequests: 0,
  };

  const principal = { kind: "human_local", installation_id: UUID_1, account_id: UUID_2 };

  const adminOps = buildCatalogue({
    resources_read: ["granted", "tenant"],
    events_read_metadata: ["granted", "tenant"],
    events_read_content: ["granted", "tenant"],
    events_export: ["granted", "tenant"],
    events_stream: ["granted", "tenant"],
    journal_trends_read: ["granted", "tenant"],
    summary_read: ["granted", "tenant"],
    brokers_read: ["granted", "tenant"],
    workers_read: ["granted", "tenant"],
    quota_read: ["granted", "tenant"],
    usage_read: ["granted", "tenant"],
    memberships_read: ["granted", "tenant"],
    configuration_read: ["granted", "tenant"],
    memberships_manage: ["granted", "tenant"],
    grants_manage: ["granted", "tenant"],
    launch_approve: ["granted", "tenant"],
    session_launch_prepare: ["granted", "tenant"],
    session_launch: ["granted", "tenant"],
    session_message_send: ["granted", "tenant"],
    session_messages_read: ["granted", "tenant"],
    session_attribution_read: ["granted", "tenant"],
    egress_policies_read: ["granted", "tenant"],
    egress_attempts_read: ["granted", "tenant"],
    egress_grants_read: ["granted", "tenant"],
    egress_coverage_read: ["granted", "tenant"],
    egress_summary_read: ["granted", "tenant"],
    egress_grant_approve: ["granted", "tenant"],
    egress_grant_revoke: ["granted", "tenant"],
  });

  const personalOps = buildCatalogue({
    resources_read: ["granted", "own_and_shared"],
    events_read_metadata: ["granted", "own_and_shared"],
    events_stream: ["granted", "own_and_shared"],
    journal_trends_read: ["granted", "own_and_shared"],
    summary_read: ["granted", "own_and_shared"],
    egress_policies_read: ["granted", "own_and_shared"],
    egress_summary_read: ["granted", "own_and_shared"],
  });

  function identityPayload() {
    return {
      version: 1,
      principal,
      display_name: "Claire Moreau",
      authentication: { method: "local_credential", credential_id: UUID_2, expires_at: null },
      contexts: [
        {
          id: CTX_ADMIN,
          tenant_id: "asterive-hermetic",
          tenant_display_name: "Astérive Systèmes",
          organization_scope: "asterive-org",
          mode: "administration",
          capabilities: [
            "read_metadata", "read_content", "export", "read_tenant_metadata",
            "manage_memberships", "manage_grants", "read_broker_registry", "read_worker_registry",
            "approve_launch", "read_memberships", "read_configuration", "launch_session",
            "send_session_message", "approve_egress", "stop_session",
          ],
          membership_revision: "1",
          authorization_version: SHA_A,
          expires_at: expiresIso,
          operations: adminOps,
        },
        {
          id: CTX_PERSONAL,
          tenant_id: "asterive-hermetic",
          tenant_display_name: "Astérive Systèmes",
          organization_scope: "asterive-org",
          mode: "personal",
          capabilities: ["read_metadata"],
          membership_revision: "1",
          authorization_version: SHA_A,
          expires_at: expiresIso,
          operations: personalOps,
        },
      ],
      contexts_complete: true,
      read_profiles: {
        broker_registry: "human_broker_registry_owned_v1",
        worker_registry: "human_worker_registry_owned_v1",
      },
    };
  }

  const server = createServer(async (req, res) => {
    const urlObj = new URL(req.url || "/", "http://127.0.0.1");
    const path = urlObj.pathname;
    const method = req.method || "GET";

    // Public endpoints
    if (path === "/healthz") return sendJson(res, 200, { status: "ok" });
    if (path === "/api/v1/status") {
      return sendJson(res, 200, {
        schema_version: 1,
        product: "ai-guard",
        version: appVersion,
        component: "dashboard",
        deployment_mode: "enterprise",
        build: { id: "ci-hermetic", revision: buildRev },
      });
    }
    if (path === "/api/v1/gateway/status") {
      return sendJson(res, 200, {
        schema_version: 1,
        product: "ai-guard",
        version: appVersion,
        component: "gateway",
        deployment_mode: "enterprise",
        build: { id: "ci-hermetic", revision: buildRev },
      });
    }
    if (path === "/auth/oidc/status") {
      return sendJson(res, 200, { version: 1, enabled: false });
    }

    // Authenticated Human API
    if (path.startsWith("/api/v1/human/")) {
      const auth = req.headers.authorization || "";
      if (auth !== `Bearer ${VALID_TOKEN}`) {
        return sendJson(res, 401, {
          error: { code: "credential_invalid", message: "The credential is invalid.", retry_action: "reauthenticate" },
        });
      }
      const ctxId = String(req.headers["x-aiguard-context"] || CTX_ADMIN);
      const isPersonal = ctxId === CTX_PERSONAL;
      const evaluatedAt = nowIso();
      const anchors = {
        version: 1,
        context_id: ctxId,
        authorization_version: SHA_A,
        evaluated_at: evaluatedAt,
        read_receipt: receipt(),
      };

      if (path === "/api/v1/human/identity") return sendJson(res, 200, identityPayload());

      if (path === "/api/v1/human/capabilities") {
        return sendJson(res, 200, {
          version: 1,
          evaluated_at: evaluatedAt,
          deployment_mode: "enterprise",
          caller_role: isPersonal ? "user" : "admin",
          caller_capabilities: isPersonal ? ["read_metadata"] : ["read_metadata", "approve_egress"],
          features: {
            guard_v1_enabled: true,
            aifm_mode2_enabled: true,
            persistent_sessions_enabled: true,
            multi_tenant_enabled: true,
            kubernetes_enabled: true,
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
                id: "strict",
                label_fr: "Strict",
                label_en: "Strict",
                description_fr: "Refus total par défaut",
                description_en: "Default deny all",
                ttl_hours: 24,
                destinations: [],
              },
            ],
            known_hosts: [
              { host: "api.github.com", port: 443, protocol: "https", category: "code", label_fr: "API GitHub", label_en: "GitHub API" },
            ],
            worker_images: [{ image: "agentsandbox-worker:ci-hermetic", label: "Worker CI", source: "default" }],
            ai_providers: [],
            action_kinds: [
              { id: "network_connect", aliases: ["network_egress"], label_fr: "Connexion réseau", label_en: "Network connection", target_kind: "host_port", example_target: "api.github.com:443" },
            ],
            tenants: [{ id: "asterive-hermetic", label: "Astérive Systèmes" }],
            roles: [{ id: "admin", label_fr: "Administrateur", label_en: "Administrator" }],
          },
          read_receipt: receipt(),
        });
      }

      if (path === "/api/v1/human/summary") {
        const win = urlObj.searchParams.get("window") || "24h";
        const spanDays = win === "30d" ? 30 : win === "7d" ? 7 : 1;
        const fromIso = new Date(Date.now() - spanDays * 86400_000).toISOString();
        const none = { status: "not_granted" };
        return sendJson(res, 200, {
          ...anchors,
          mode: isPersonal ? "personal" : "administration",
          period: { window: win, from: fromIso, to: evaluatedAt },
          consistency: "transaction_snapshot",
          sections: {
            resources: { status: "ready", coverage: "authorized_selection", data: { total: "1", by_kind: { session: "1", agent: "0", sandbox: "0", project: "0" } } },
            decisions: { status: "ready", coverage: "verified_journal", data: { by_outcome: { allow: "42", deny: "3", review: "1" }, complete: true, oldest_counted_at: fromIso } },
            workers: isPersonal ? none : { status: "ready", coverage: "tenant_worker_registry", data: { total: "1", by_state: { reserved: "0", running: "1", terminal: "0" } } },
            brokers: isPersonal ? none : { status: "ready", coverage: "tenant_broker_registry", data: { total: "1", by_state: { unseen: "0", current: "1", stale: "0", expired: "0", revoked: "0", clock_uncertain: "0" } } },
            quota: isPersonal ? none : { status: "ready", coverage: "tenant_worker_reservations", data: { max_active_workers: "100", max_cpu_millis: "200000", max_memory_bytes: "107374182400", held_workers: "1", held_cpu_millis: "2000", held_memory_bytes: "1073741824" } },
            usage: none,
            attention: { status: "ready", coverage: "authorized_selection", data: { total: "0", items: [] } },
            memberships: isPersonal ? none : { status: "ready", coverage: "tenant_identity_memberships", data: { total: "2", active: "2", inactive: "0" } },
          },
        });
      }

      if (path === "/api/v1/human/journal/trends") {
        const win = urlObj.searchParams.get("window") || "24h";
        const cfg = win === "30d" ? { n: 30, min: 1440 } : win === "7d" ? { n: 28, min: 360 } : { n: 24, min: 60 };
        const endMs = Date.now();
        const stepMs = cfg.min * 60_000;
        const buckets = Array.from({ length: cfg.n }, (_, i) => ({
          start_at: new Date(endMs - (cfg.n - i) * stepMs).toISOString(),
          end_at: new Date(endMs - (cfg.n - i - 1) * stepMs).toISOString(),
          coverage: "complete",
          counts: { allow: i % 3 === 0 ? 4 : 2, deny: i === cfg.n - 1 ? 1 : 0, review: 0, unspecified: 0 },
        }));
        return sendJson(res, 200, { ...anchors, window: win, time_basis: "received_at_utc", buckets });
      }

      if (path === "/api/v1/human/guard/telemetry") {
        const win = urlObj.searchParams.get("window") || "24h";
        return sendJson(res, 200, {
          version: 1,
          window: win,
          evaluated_at: evaluatedAt,
          verdicts: { allow: 42, deny: 3, require_approval: state.approvals.filter((a) => a.status === "pending").length },
          latency_ms: { p50: 1.2, p95: 4.1, samples: 46 },
          buckets: [{ start_at: baseTime, end_at: evaluatedAt, allow: 42, deny: 3, require_approval: 1, count: 46, p50_ms: 1.2, p95_ms: 4.1, egress_blocked: 2 }],
          kill_switches: {
            active_count: 1,
            total_count: 1,
            recent: [{
              revocation_id: "rev-hermetic-1",
              subject_kind: "session",
              subject_label: "Session CI Hermetic",
              subject_key: "sess-key-1",
              scope: "project",
              project_label: "Astérive Core",
              reason: "Arrêt préventif CI",
              actor_display_name: "Claire Moreau",
              revoked_at: baseTime,
              active: true,
            }],
          },
          egress: { blocked_count: 2, allowed_count: 18, active_grants: 1, recent_blocks: [] },
          read_receipt: receipt(),
        });
      }

      if (path === "/api/v1/human/approvals" && method === "GET") {
        return sendJson(res, 200, { version: 1, evaluated_at: evaluatedAt, items: state.approvals, read_receipt: receipt() });
      }

      const decisionMatch = /^\/api\/v1\/human\/approvals\/([^/]+)\/decide$/.exec(path);
      if (decisionMatch && method === "POST") {
        const body = await readJsonBody(req);
        const target = state.approvals.find((a) => a.approval_id === decodeURIComponent(decisionMatch[1]));
        if (!target) {
          return sendJson(res, 404, { error: { code: "not_found", message: "Approval not found.", retry_action: "none" } });
        }
        state.decisionRequests += 1;
        const decision = body.decision === "approve" ? "approve" : "deny";
        target.status = decision === "approve" ? "approved" : "denied";
        target.can_decide = false;
        return sendJson(res, 200, {
          version: 1,
          approval_id: target.approval_id,
          decision,
          decided_at: evaluatedAt,
          audit_event_id: UUID_2,
          audit_hash: SHA_B,
        });
      }

      if (path === "/api/v1/human/egress/policies" && method === "GET") {
        return sendJson(res, 200, { version: 1, evaluated_at: evaluatedAt, items: state.egressPolicies, read_receipt: receipt() });
      }
      if (path === "/api/v1/human/egress/summary") {
        return sendJson(res, 200, {
          version: 1, evaluated_at: evaluatedAt, active_policies: state.egressPolicies.length, active_grants: 1,
          pending_reviews: 0, allowed_attempts: 18, denied_attempts: 2, direct_drops: 1, revoking_policies: 0,
          active_kill_switches: 1, default_deny_active: true, read_receipt: receipt(),
        });
      }
      if (path === "/api/v1/human/egress/coverage") {
        return sendJson(res, 200, {
          version: 1, evaluated_at: evaluatedAt, default_policy: "deny_all", enforcement_mode: "web_egress_mediator",
          broker_proxy: { status: "active", open_channels: 1, last_channel_at: evaluatedAt },
          web_egress_mediator: { status: "configured", revocation_latency_max_seconds: 15, enforces_pinned_ip_dial: true, enforces_ssrf_block: true },
          direct_attempt_sensor: { status: "observed", backend: "k8s_cilium_hubble", host_platform: "linux", observed_drops_total: 1, last_observation_at: evaluatedAt, honesty_note: "Observed via Cilium Hubble." },
          tls_inspection: { mode: "opaque_connect_tunnel", inspects_payload: false, note: "Opaque TCP CONNECT tunnel." },
          remote_tools: { web_tools_mediated: true, mcp_remote_mediated: true, uncovered_paths: [] },
          read_receipt: receipt(),
        });
      }
      if (path === "/api/v1/human/egress/grants") {
        return sendJson(res, 200, {
          version: 1, evaluated_at: evaluatedAt, items: [{
            grant_id: "tenant:asterive:r1", source_kind: "policy_scope", selector_kind: "tenant",
            session_id: null, session_label: "Astérive Systèmes", revision: "1", epoch: "1", status: "active",
            destinations: [{ host: "api.github.com", port: 443, protocol: "https" }],
            approver_display_name: "Claire Moreau", reason: null, issued_at: baseTime, expires_at: expiresIso,
            revoked_at: null, can_revoke: !isPersonal,
          }],
          read_receipt: receipt(),
        });
      }
      if (path === "/api/v1/human/egress/attempts") {
        return sendJson(res, 200, {
          version: 1, evaluated_at: evaluatedAt, has_more: false, next_cursor: null, items: [{
            attempt_id: "att-hermetic-1", kind: "decision", decision_id: "dec-1", grant_id: null,
            session_id: UUID_3, session_label: "Session CI", worker_id: "wrk-1", destination: "api.github.com:443",
            host: "api.github.com", port: 443, protocol: "https", outcome: "allow", reason: "allowed_by_policy",
            policy_source: "tenant_policy", connection_status: "connected", connection_failure: null,
            bytes_up: 512, bytes_down: 2048, duration_ms: 42, ipv4_no_route: null, ipv6_no_route: null,
            observed_at: baseTime, audit_seq: "12", can_approve: false,
          }],
          read_receipt: receipt(),
        });
      }
      if (path === "/api/v1/human/egress/simulate" && method === "POST") {
        const body = await readJsonBody(req);
        const host = String(body.host || "").toLowerCase();
        const ssrf = host.startsWith("169.254.") || host.startsWith("127.") || host === "localhost";
        const allowed = !ssrf && host === "api.github.com";
        return sendJson(res, 200, {
          version: 1, evaluated_at: evaluatedAt, host, port: Number(body.port || 443),
          protocol: String(body.protocol || "https"), session_id: body.session_id ?? null,
          verdict: allowed ? "allow" : "deny",
          reason_code: ssrf ? "ssrf_blocked" : allowed ? "allowed_by_policy" : "not_in_policy",
          matched_policy_id: allowed ? "tenant:asterive:r1" : null,
          matched_grant_id: null, ssrf_blocked: ssrf, mutated: false, read_receipt: receipt(),
        });
      }

      if (path === "/api/v1/human/resources") {
        return sendJson(res, 200, {
          version: 1, context_id: ctxId, authorization_version: SHA_A,
          items: [{ resource: { kind: "session", resource_id: UUID_3 }, owner: principal, revision: "1", permissions: { metadata: true, content: true, export: true } }],
          next_cursor: null, has_more: false, coverage: "authorized_selection", read_receipt: receipt(),
        });
      }
      if (path === "/api/v1/human/events/recent" || path === "/api/v1/human/events") {
        return sendJson(res, 200, {
          version: 1, context_id: ctxId, authorization_version: SHA_A,
          items: [{
            metadata: {
              id: UUID_4, timestamp: baseTime, received_at: baseTime, kind: "control.guard_v1.evaluate",
              source: "control_gateway", provenance: "observed", coverage: "complete",
              resource: { kind: "session", resource_id: UUID_3 }, decision: "allow",
            },
            content: null,
          }],
          next_cursor: null, has_more: false, coverage: "authorized_selection", read_receipt: receipt(),
        });
      }
      if (path === "/api/v1/human/events/stream") {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", connection: "keep-alive" });
        res.write(": keepalive\n\n");
        req.on("close", () => res.end());
        return;
      }
      if (path === "/api/v1/human/owned/sessions/targets") {
        return sendJson(res, 200, { version: 1, context_id: ctxId, authorization_version: SHA_A, evaluated_at: evaluatedAt, items: [], has_more: false, next_cursor: null, read_receipt: receipt() });
      }
      if (path === "/api/v1/human/persistent-sessions" || path === "/api/v1/human/persistent-sessions/pages") {
        return sendJson(res, 200, { schema_version: "ai-guard.persistent-sessions.v2", items: [], total_count: 0, limit: 25, offset: 0, has_more: false });
      }
      if (path === "/api/v1/human/persistent-workspaces") {
        return sendJson(res, 200, { schema_version: "aifm.persistent-workspace.v1", items: [] });
      }
      if (path === "/api/v1/human/ephemeral-sandboxes") {
        return sendJson(res, 200, { schema_version: "ai-guard.ephemeral-sandboxes.v1", enabled: true, active_count: 0, awaiting_approval_count: 0, destroyed_count: 0, residual_pods_total: 0, items: [] });
      }
      if (path === "/api/v1/human/owned/brokers") {
        return sendJson(res, 200, {
          ...anchors, source: "tenant_broker_registry", consistency: "live_keyset", runtime_inventory: "unknown",
          profile: "human_broker_registry_owned_v1", count_scope: "page", items: [], has_more: false, next_cursor: null,
        });
      }
      if (path === "/api/v1/human/workers") {
        return sendJson(res, 200, {
          ...anchors, source: "tenant_worker_broker_registry", consistency: "snapshot_per_page",
          runtime_inventory: "unknown", registry_status: "available", items: [], has_more: false, next_cursor: null,
        });
      }
      if (path === "/api/v1/human/admin/memberships") {
        if (isPersonal) return sendJson(res, 403, { error: { code: "permission_denied", message: "Permission denied.", retry_action: "none" } });
        return sendJson(res, 200, {
          ...anchors, source: "tenant_identity_memberships", consistency: "snapshot_per_page",
          items: [{ membership_id: UUID_3, principal, display_name: "Claire Moreau", account_active: true, organization_scope: "asterive-org", capabilities: ["read_metadata", "read_memberships"], revision: "1", active: true, credentials: [], credentials_complete: true, own: true }],
          has_more: false, next_cursor: null,
        });
      }
      if (path === "/api/v1/human/admin/quota") {
        if (isPersonal) return sendJson(res, 403, { error: { code: "permission_denied", message: "Permission denied.", retry_action: "none" } });
        return sendJson(res, 200, {
          ...anchors, source: "tenant_worker_reservations", max_timeout_seconds: "3600",
          quota: { max_active_workers: "100", max_cpu_millis: "200000", max_memory_bytes: "107374182400", held_workers: "1", held_cpu_millis: "2000", held_memory_bytes: "1073741824" },
        });
      }
      if (path === "/api/v1/human/admin/usage") {
        if (isPersonal) return sendJson(res, 403, { error: { code: "permission_denied", message: "Permission denied.", retry_action: "none" } });
        return sendJson(res, 200, {
          ...anchors, source: "tenant_terminal_allocations", method_version: 1, billable: false,
          items: [], has_more: false, next_cursor: null,
        });
      }
      if (path === "/api/v1/human/admin/configuration") {
        if (isPersonal) return sendJson(res, 403, { error: { code: "permission_denied", message: "Permission denied.", retry_action: "none" } });
        return sendJson(res, 200, {
          ...anchors,
          entries: [
            { axis: "storage", key: "backend", value: "sqlite", provenance: "configured" },
            { axis: "egress", key: "mode", value: "default_deny", provenance: "configured" },
          ],
        });
      }
      if (path === "/api/v1/human/admin/integrity") {
        if (isPersonal) return sendJson(res, 403, { error: { code: "permission_denied", message: "Permission denied.", retry_action: "none" } });
        return sendJson(res, 200, {
          tenant_id: "asterive-hermetic", valid: true, event_count: 12, head_hash: SHA_A, error: null, stored_events: 12,
          retention: { capability: true, segments: 0, archived_through_seq: 0, reclaimed_events: 0, reclaimed_bytes: 0, last: null, segment_list: [] },
          read_receipt: receipt(),
        });
      }

      return sendJson(res, 404, { error: { code: "not_found", message: `Unhandled stub route: ${path}`, retry_action: "none" } });
    }

    // Static asset serving from front/dist (SPA fallback to index.html)
    const cleanPath = path === "/" ? "/index.html" : path;
    let filePath = resolve(DIST_DIR, "." + cleanPath);
    if (!filePath.startsWith(DIST_DIR) || !existsSync(filePath) || statSync(filePath).isDirectory()) {
      filePath = join(DIST_DIR, "index.html");
    }
    const bytes = readFileSync(filePath);
    const mime = MIME_TYPES[extname(filePath)] || "application/octet-stream";
    res.writeHead(200, {
      "content-type": mime,
      "content-length": bytes.byteLength,
      "cache-control": "no-store",
    });
    res.end(bytes);
  });

  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    validToken: VALID_TOKEN,
    state,
    close: () => new Promise((resolveClose) => server.close(resolveClose)),
  };
}
