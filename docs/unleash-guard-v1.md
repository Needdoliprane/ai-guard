# Unleash ↔ AI-Guard Integration (`GuardPort v1` / `EXT-GUARD`)

[English](unleash-guard-v1.md) · [Français](unleash-guard-v1.fr.md)

This document specifies the HTTP/TLS contract, security model, operations, and explicit V1 limits of the **Unleash GuardPort v1 / v1.1** (`EXT-GUARD`) opt-in facade served by `agentsandbox gateway`.

## 1. Coexistence with V1 Surfaces

The dedicated `/v1/*` facade coexists cleanly alongside all active `agentsandbox gateway` surfaces in nominal V1 `owned_sources` mode:

- `/healthz`, `/api/v1/status`, `/api/v1/gateway/status` (orchestrator probe and public build identity)
- `/api/v1/human/*`, `/auth/oidc/*`, `/api/v1/egress/policies/*`, `/api/v1/owned/brokers/*` (V1 nominative `owned_sources` control plane)
- `/api/v1/installations/{installation_id}/*` (opt-in Mode 2 AIFM-023 surface, enabled only with `--aifm-config`)

*(V1 note: retired legacy routes `/api/v1/decide` and `/api/decide` return `503 identity_unavailable` in `owned_sources` mode; there is no `/api/v1/supervision/*` route — the Supervision UI reads `/api/v1/human/*` routes.)*

In default V1 `owned_sources` mode, `/v1/*` is **closed by default (`404 Not Found`)** unless `--guard-v1-config <file>` is explicitly provided. An optional prefix (`--guard-v1-prefix /tenant-a` or `path_prefix` in config) may be mounted in addition to `/v1/*`.

In standalone mode, the gateway returns an empty `404` without an `Allow` header for both disabled machine namespaces (`/v1/*` and `/api/v1/installations/*`). This closure executes before browser origin checks; active routes retain their origin enforcement.

## 2. `/v1/*` Endpoints and Authorization Matrix

| Route | `Runner` | `Viewer` | No token |
|---|---|---|---|
| `GET /v1/health` | `200` | `200` | `401 UNAUTHORIZED` |
| `GET /v1/capabilities` | `200` | `200` | `401 UNAUTHORIZED` |
| `POST /v1/evaluate` | `200` | `403 FORBIDDEN_ROLE` | `401 UNAUTHORIZED` |
| `POST /v1/revocations` | `200` | `403 FORBIDDEN_ROLE` | `401 UNAUTHORIZED` |
| `GET /v1/revocations/{revocation_id}` | `200` | `200` | `401 UNAUTHORIZED` |
| `GET /v1/policy/summary` | `200` | `200` | `401 UNAUTHORIZED` |
| `GET /v1/audit/{audit_ref}` | `200` | `200` | `401 UNAUTHORIZED` |

Bearer authentication and optional mTLS client certificate checks execute **before** reading the JSON body or resolving path parameters. `tenant_id` derives exclusively from the authenticated credential (never the request payload). Reserved attributes `tenant`, `tenant_id`, and `credential_role` are refused with `400 INVALID_REQUEST` before any decision is persisted.

### Negotiated Versioning (Closed `v1` vs Extended `v1.1`)

- `x-unleash-guard-contract: unleash.guard.v1` (or omitted): strictly closed responses with zero extra root fields on `GET /v1/health` (max 6 fields) and `POST /v1/evaluate` (max 10 fields), bit-compatible with `#[serde(deny_unknown_fields)]` in `unleash-guard-adapter`.
- `x-unleash-guard-contract: unleash.guard.v1.1`: extended structured envelope (`policy_revision`, `policy_digest`, `capabilities`, `subject`, `isolation_requirements`, `approval_resolution`, `reasons[]`, `audit_ref`, `request_hash`).
- Any unknown or mismatched version between header and `schema_version` returns `400 UNSUPPORTED_CONTRACT_VERSION`.

`POST` endpoints verify agreement between body and header versions. Both contracts have distinct schemas for `health` and `evaluate`; shared resources preserve their v1 schema and HMAC domain. On active routes, unexpected query parameters, unsupported HTTP methods, and gateway HTTP rejections produce structured errors. Role and `Content-Type` checks precede reading the 256 KiB cap. TLS handshake failures occur before HTTP. `HEAD` responses carry an empty body.

### Draft 2020-12 JSON Schemas and Cryptographic Test Vectors

All closed schemas (`additionalProperties: false`) and canonical RFC 8785 JCS + HMAC-SHA256 test vectors live under [`schemas/`](../schemas/):

- [guard-v1-health.schema.json](../schemas/guard-v1-health.schema.json)
- [guard-v1-capabilities.schema.json](../schemas/guard-v1-capabilities.schema.json)
- [guard-v1-evaluate-request.schema.json](../schemas/guard-v1-evaluate-request.schema.json)
- [guard-v1-evaluate-response.schema.json](../schemas/guard-v1-evaluate-response.schema.json)
- [guard-v1-evaluate-v1_1-request.schema.json](../schemas/guard-v1-evaluate-v1_1-request.schema.json)
- [guard-v1-evaluate-v1_1-response.schema.json](../schemas/guard-v1-evaluate-v1_1-response.schema.json)
- [guard-v1-revocation.schema.json](../schemas/guard-v1-revocation.schema.json)
- [guard-v1-policy-summary.schema.json](../schemas/guard-v1-policy-summary.schema.json)
- [guard-v1-audit-reference.schema.json](../schemas/guard-v1-audit-reference.schema.json)
- [guard-v1-error.schema.json](../schemas/guard-v1-error.schema.json)
- [guard-v1-jcs-hmac-vectors.json](../schemas/guard-v1-jcs-hmac-vectors.json)

Both peers use `serde_jcs 0.2.0` to canonicalize signed bytes per RFC 8785. Integer protocol fields representing revisions, counters, or timestamps must remain exact integers in `[-(2^53 - 1), 2^53 - 1]`. Missing expiries are omitted from the signed payload (so `deny` signs differently from `allow` with an expiry).

## 3. Native TLS 1.2+ / TLS 1.3 and mTLS Transport

`agentsandbox gateway` supports native `tokio-rustls` transport flags (zero system OpenSSL dependency; TLS < 1.2 forbidden):

```bash
agentsandbox gateway \
  --listen 127.0.0.1:8443 \
  --tenants-file /etc/ai-guard/tenants.json \
  --human-sources-manifest /etc/ai-guard/manifest.json \
  --human-control-config-revision 1 \
  --policy /etc/ai-guard/policy.json \
  --guard-v1-config /etc/ai-guard/guard-v1.json \
  --tls-cert /etc/ai-guard/pki/gateway.crt \
  --tls-key /etc/ai-guard/pki/gateway.key \
  --mtls-ca-cert /etc/ai-guard/pki/ca.crt
```

- `--tls-cert` and `--tls-key` enable TLS 1.3 / TLS 1.2 on the public listener.
- `--mtls-ca-cert` enforces `WebPkiClientVerifier` at the TLS handshake: clients without a valid certificate chained to this CA are rejected at transport level.
- When `mtls_allowed_identities` is configured for a tenant in `--guard-v1-config`, the gateway matches the presented client certificate against SAN DNS, SAN URI, CN, or SHA-256 fingerprint (`sha256:<64hex>`); mismatches return `403 MTLS_IDENTITY_MISMATCH`.

### `--guard-v1-config` Format

```json
{
  "path_prefix": null,
  "default_tenant": {
    "rules": {
      "policy_revision": 12,
      "profile": "strict",
      "allowed_workspace_roots": ["/workspace"],
      "allowed_connectors": ["linear"],
      "denied_connectors": [],
      "allowed_egress_hosts": ["api.github.com"],
      "denied_egress_hosts": [],
      "allowed_model_providers": ["ollama"],
      "model_local_only": false,
      "default_allow_ttl_ms": 60000,
      "default_approval_ttl_ms": 300000,
      "default_server_budget_ms": 1800,
      "jev_max_timeout_ms": 4500,
      "jev_fail_mode": "unavailable",
      "max_requests_per_second": 200,
      "external_admin_url": null
    }
  },
  "tenants": {
    "tenant-a": {
      "hmac_key_file": "/run/secrets/tenant-a-hmac.key",
      "runner_token_file": "/run/secrets/tenant-a-runner.token",
      "viewer_token_file": "/run/secrets/tenant-a-viewer.token",
      "mtls_allowed_identities": ["unleash-tenant-a"],
      "rules": {
        "policy_revision": 12,
        "profile": "strict",
        "allowed_workspace_roots": ["/workspace", "/projects/alpha"]
      }
    }
  }
}
```

Referenced secret files (`hmac_key_file`, `runner_token_file`, `viewer_token_file`, and optional per-peer `peer_credentials[].token_file`) are loaded via `control_fs::read_trusted_projected_file` and merged into the gateway `Redactor` **before** opening SQLite stores; `GatewayState::with_guard_v1` enforces fail-closed that `owned_sources` stores cover all GuardPort secrets. Each `peer_credentials` entry binds a distinct `peer_id`, `role` (`runner` or `viewer`), `token_file`, optional peer-scoped `mtls_allowed_identities`, and optional fail-closed `required_contract_version` (e.g. `"unleash.guard.v1.1"` for `ovpt-dam`, rejecting any explicit downgrade to `unleash.guard.v1` or missing version header on operational routes with `400 UNSUPPORTED_CONTRACT_VERSION`). Under `unleash.guard.v1.1`, the closed `subject` object in `schemas/guard-v1-evaluate-v1_1-request.schema.json` carries optional canonical `data_workspace_id` (non-nil UUID) and `data_workspace_slug` (`^[a-z0-9][a-z0-9-]{0,62}$`) without relaxing `additionalProperties: false`.

## 4. SQLite Storage, Genesis Activation, and Integrity (`Store::validate_schema`)

AI-Guard uses its native **genesis-activated capability family** mechanism without destructive migrations across `user_version` 2..=16:

1. Until a tenant performs its first GuardPort v1 write, its SQLite schema stays completely unchanged.
2. On the first `/v1/evaluate` or `/v1/revocations` write for a tenant, one atomic transaction appends `control.guard_v1.genesis` into the hash-chained `events` log, creates `guard_v1_meta`, `guard_v1_evaluations`, `guard_v1_revocations` + indexes, and writes the event and indexed projection.
3. On subsequent opens and on every `GET /v1/audit/{audit_ref}`, `Store::validate_schema` validates exact table/index allowlists and row counts, `audit::control::validate_projections` replays events against projections, and `GET /v1/audit/{audit_ref}` runs `PRAGMA integrity_check` + full `prev_hash`/`hash` verification (`500 AUDIT_INTEGRITY_ERROR` on tampering, flipping `GET /v1/health` to `"unavailable"`).

## 5. Timeout Budgets (Unleash vs Jev) and Rate Limiting

- **Without remote Jev LLM**: Unleash default `evaluate_timeout_ms = 2000` and AI-Guard `default_server_budget_ms = 1800` work out of the box.
- **With remote Jev LLM (`--jev-backend typesafe`)**: configure **`evaluate_timeout_ms = 6000`** on Unleash and server budget `5000 ms` with `jev_max_timeout_ms <= 4500` on AI-Guard.
- **TCP drop recovery**: replay with the same `request_id` or `evaluation_id` (dual idempotency returns the committed decision without re-invoking Jev) or query `GET /v1/audit/eval:<evaluation_id>` / `GET /v1/audit/req:<request_id>` (secondary replay `request_id` aliases are durably chained via `control.guard_v1.request_alias`; divergent reuse returns `409 IDEMPOTENCY_CONFLICT`).
- **Backpressure `429`**: exceeding `max_requests_per_second` returns `429 RATE_LIMITED` with integer `Retry-After` in `1..=60` and never fabricates a `deny`.

## 6. Advertised Capabilities and Explicit V1 Limits

| Capability (`GET /v1/capabilities`) | V1 Value | Rationale / Explicit Limit |
|---|---|---|
| `supports_revocation` | `true` | Durable SQLite revocations (`agent`, `invocation`, `replay_worker`, `principal`, `role_version`, `skill_version`, `control_plane`, `mission`, `data_workspace`, `tenant`) surviving restarts. When durable audit storage is temporarily unavailable, revocation still succeeds in-memory and emits optional `"audit": "unavailable"` (signed in HMAC and explicitly constrained by `schemas/guard-v1-revocation.schema.json`; omitted on nominal committed revocations; `null`, unknown values, and extra fields rejected). |
| `supports_remote_approval` | `true` | Authoritative two-phase `require_approval` flow: by default (`require_local_human_approval: true`), Phase 2 requires a local human `approve` recorded via `POST /api/v1/human/approvals/{id}/decide` (both `approval_v1` and `none_accepted` profiles) verified atomically inside SQLite against concurrent `deny`, revocations, expiration, and single-use consumption (`APPROVAL_PENDING_LOCAL_HUMAN`, `APPROVAL_DENIED`, `APPROVAL_ALREADY_CONSUMED`). Every `/v1/health`, `/v1/capabilities`, `/v1/policy/summary`, and `/v1/evaluate` response publishes `x-aiguard-approval-authority` (`local_human_required` or `remote_delegation_opt_in`), `x-aiguard-approval-correlation: previous_evaluation_id`, and `x-aiguard-approval-endpoint` when local human approval is required (`CDX-SYS-008`). Every signed response and idempotent replay emits `x-unleash-guard-key-id` when `hmac_key_id` is configured, and retained `hmac_previous_keys` are registered in the gateway redactor (`CDX-GUARD-019`). Wire IDs (`evaluation_id`, `authorization_evaluation_id`, `previous_evaluation_id`) and `intent_digest` are bounded to `1..=128` ASCII characters (`CDX-GUARD-018`). |
| `supports_policy_summary` | `true` | HMAC-signed `GET /v1/policy/summary` (with `x-unleash-guard-key-id`). |
| `supports_audit_reference` | `true` | `GET /v1/audit/{audit_ref}` (`audit:<t>:seq:<n>`, `eval:<uuid>`, `req:<uuid>`, `rev:<uuid>`) with SQLite integrity verification and `x-unleash-guard-key-id`. |
| `supported_obligations` | `[]` | Initial profile `unleash.guard_mapping.none_accepted.v1`: every `allow` emits `constraints: []`. |
| `supports_suspend_resume` | `true` if `--aifm-config` is active, else `false` | Reflects whether Mode 2 AIFM suspend/resume (`POST .../suspend-for-approval` & `.../resume`) is enabled on the gateway. |
| `supports_execute_authorized_action` | `false` | Delegated execution is outside V1 (`ADR-10`: Unleash executes locally). |
| `supports_remote_policy_write` | `false` | Policies remain operator-managed on AI-Guard (read-only over `/v1/*`). |
| MySQL storage for `/v1/*` | Disabled in V1 | `/v1/*` requires per-tenant SQLite `Store`; MySQL tenants return `503 SERVICE_UNAVAILABLE` (fail-closed). |
| Jev arbitration on `rust-rules` / `local-openai` | Conservative `review` | Only the TypeSafe backend evaluates the structured 10-effect GuardPort state; local backends return conservative `review` (`require_approval`). |
