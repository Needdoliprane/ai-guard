# Contract — Persistent Unleash Workspaces & Zero-Trust Web UI Proxy (`aifm.persistent-workspace.v1`)

> **Status**: Runtime configuration and lifecycle corrections are under validation (Mandat 61, version `0.0.1`). The original Mandat 41 evidence does not qualify this checkout or a production deployment.
> **Coordinated mandates**: Mandat 41 (`ai-guard`), Mandat 42 (`Unleash`), Mandat 43 (`ovpt-aifm`), Mandat 44 (`ovpt-hector`).

## 1. Purpose & Security Model

In addition to ephemeral one-shot sandboxes, Mode 2 AIFM (`--aifm-config`) supports **persistent Unleash interactive workspaces** where a dedicated volume (`/workspace`) persists across pause/resume cycles while every UI interaction traverses AI-Guard's authenticated reverse proxy.

`AifmService::open_from_config` attaches the runtime explicitly selected by
`persistent_workspaces` in the private AIFM configuration. Omit that field to
leave runtime operations unavailable; there is no default engine or fallback.
Browser access also requires `ui_proxy_origin` on a hostname distinct from the
dashboard origin, so workspace cookies cannot reach the administrative host.

```json
{
  "ui_proxy_origin": "https://workspaces.example.test",
  "persistent_workspaces": {
    "runtime_kind": "docker",
    "program": "/usr/bin/docker",
    "internal_network": "aiguard-workspaces"
  }
}
```

For Kubernetes, select `runtime_kind: "kubernetes"` with an absolute `program`
and `kubeconfig`, an explicit `context`, and `storage_class_name`. The namespace,
service account, isolated RuntimeClass, and worker mTLS secret come from the
configured Mode 2 Kubernetes authority. The backend passes `--kubeconfig` and
`--context` explicitly; it does not select the host's current context. These
settings select a driver; they do not prove a running or qualified workload.

### Non-negotiable invariants

1. **Strict isolation (`1 workspace = 1 tenant + 1 owner`)**: no cross-tenant or cross-owner workspace sharing; IDOR on `workspace_id` returns `403 Forbidden`.
2. **Zero host port / Zero direct Ingress**: worker containers/Pods NEVER expose a host port or direct Ingress. All HTTP, SSE, and WebSocket traffic passes through `/ui-proxy/workspaces/{workspace_id}/*`.
3. **Zero-Secret workers**: LLM API keys and OAuth tokens are forbidden in worker env and mounts (`verify_worker_zero_llm_secrets`). Every LLM call traverses AIFM C14 mTLS (`UNLEASH_C14_RELAY_URL`) and every sensitive action traverses GuardPort v1.1 mTLS (`UNLEASH_GUARD_URL`, `UNLEASH_GUARD_MODE=required_fail_closed`).
4. **Hardened Docker & Kubernetes**:
   - Docker: `--pull=never`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user 1000:1000`, `--pids-limit`, `--memory`, `--cpus`, `--tmpfs /tmp:rw,noexec,nosuid,size=128m`, verified `Internal == true` network, dedicated volume `aig-pw-<tenant8>-<ws8>`.
   - Kubernetes: `ReadWriteOncePod` PVC, Pod PSS `restricted`, qualified `RuntimeClass` (`gvisor` or `kata*`), `automountServiceAccountToken: false`, strict `NetworkPolicy` (Ingress ONLY `ai-guard/gateway -> unleash-web`; Egress ONLY `gateway:8443` + `ovpt-aifm:8443` + DNS `53`).
5. **Single-use `ui-ticket` -> Cryptographically bound cookie**: tickets are stored only as `SHA-256(ticket)` in `aifm_control.sqlite`, consumed atomically inside `BEGIN IMMEDIATE`, and exchanged via `POST /_auth/exchange` into `__Secure-aiguard_ws_ui` (`Path=/ui-proxy/workspaces/{workspace_id}; Secure; HttpOnly; SameSite=Strict`) bound to `(tenant_id, owner_principal_id, workspace_id, generation)`. Browser access requires `ui_proxy_origin` on a hostname distinct from the admin dashboard; a different port alone does not isolate cookies.
6. **Live Kill-Switch & Pause tear-down**: `pause`, `kill`, `DELETE`, and tenant-wide GuardPort `/v1/revocations` revoke SQLite UI sessions and push on broadcast channels (`AifmService::subscribe_workspace_ui_revocations` + `KillSwitchCoordinator::subscribe`) to close active WebSockets (`CloseCode::Policy 1008`) and SSE streams. Pause/kill still attempt to stop the workload if durable revocation fails; a failed stop never rolls back revocation.
7. **Audit before effect**: lifecycle transitions append redacted hash-chained events to `aifm_audit_events` before committing state. Start records its request before invoking the runtime. Access removal remains permitted if its audit is unavailable.
8. **Mode 1 Standalone untouched**: when `--aifm-config` is omitted (`state.aifm == None`), `/api/v1/installations/*` and `/ui-proxy/workspaces/*` return opaque `404 Not Found`.

---

## 2. Mode 2 Control-Plane API (`/api/v1/installations/{installation_id}/persistent-workspaces`)

All Mode 2 routes require `AifmAuthenticated` (Bearer + pinned mTLS identity when configured), reject query strings (`400 INVALID_REQUEST`), and enforce `#[serde(deny_unknown_fields)]`.

| Method & Path | Role | Status | Description |
|---|---|---|---|
| `POST /persistent-workspaces` | `mission_operator` | `201` | Create persistent workspace metadata & dedicated HMAC key (`image_digest` allowlisted). |
| `GET /persistent-workspaces` | `read` / `mission_operator` | `200` | List workspaces of the installation (optional header `x-aiguard-owner-principal` filter). |
| `GET /persistent-workspaces/{workspace_id}` | `read` / `mission_operator` | `200` | Inspect one workspace (optional `x-aiguard-owner-principal` enforces `403` on mismatch). |
| `POST /persistent-workspaces/{workspace_id}/start` (alias `/resume`) | `mission_operator` | `200` | Start/resume container or Pod on its persistent volume (`generation += 1`, state `RUNNING`). |
| `POST /persistent-workspaces/{workspace_id}/pause` (alias `/sleep`) | `mission_operator` | `200` | Cut live UI sessions/WS, stop container/Pod (`SIGTERM`), keep `/workspace` intact (`PAUSED`). |
| `POST /persistent-workspaces/{workspace_id}/checkpoint` | `mission_operator` | `200` | Create verified `.tar.gz` snapshot (<= 64 MiB), record SHA-256 + `audit_seq`/`audit_hash`. |
| `POST /persistent-workspaces/{workspace_id}/ui-ticket` | `mission_operator` | `201` | Issue single-use UI ticket (`ttl_seconds` in `10..=120`, default `60`). Enforces exact `owner_principal_id` (`403` otherwise). |
| `POST /persistent-workspaces/{workspace_id}/kill` | `mission_operator` | `200` | Live Kill-Switch: revoke all UI sessions, cut WS/SSE, destroy workload. Volume deleted ONLY if `remove_volume: true`. |
| `DELETE /persistent-workspaces/{workspace_id}` | `mission_operator` | `200` | Alias of `/kill` (optional JSON body `{ "remove_volume": true, "reason": "..." }`). |

`state` is the durable control state. It does not attest that a container or Pod
has stopped. `runtime_observation` is `unknown` on durable reads (including after
a restart), `paused` in a successful pause response, and `absent` in a successful
kill response. Docker and Kubernetes drivers require a separate successful
absence query after removal; an accepted deletion alone is insufficient.
Missing backends, observation failures, and still-present workloads return `503`.
The durable revocation and UI teardown remain in effect on that error; later
reads can therefore show `PAUSED` or `KILLED` with `runtime_observation: "unknown"`.
`volume_removed: true` also requires observed volume/PVC absence. The service
does not undo revocation or report a runtime success to hide uncertainty.

### Create Request (`aifm.persistent-workspace.v1`)

```json
{
  "schema_version": "aifm.persistent-workspace.v1",
  "owner_principal_id": "oidc-sub-alice",
  "owner_display_name": "Alice Martin",
  "label": "Audit Sécurité Tâche X-Y",
  "image_digest": "sha256:...",
  "runtime_kind": "docker",
  "resources": {
    "cpu_millicores": 1000,
    "memory_mib": 1024,
    "storage_gib": 10,
    "pids_limit": 256
  },
  "idle_sleep_secs": 1800,
  "ttl_secs": 604800,
  "c14_relay_config": {
    "relay_url": "https://aifm-c14.ovpt-aifm.svc:8443/v1/relay",
    "model_profile_id": "claude-sonnet-managed",
    "mtls_secret_name": "unleash-worker-mtls",
    "guardport_url": "https://ai-guard-interconnect.ai-guard.svc:8443",
    "return_url": "https://hector.dev.ovpt.test/workspaces",
    "internal_ui_port": 3000
  }
}
```

---

## 3. Zero-Trust Web UI Proxy (`/ui-proxy/workspaces/{workspace_id}/*`)

### 3.1 Ticket Exchange (POST-only, Anti-Login-CSRF & Origin Isolation)

- `POST /ui-proxy/workspaces/{workspace_id}/_auth/exchange` with JSON body `{ "ticket": "<opaque>" }`
  - `GET /_auth/exchange` is explicitly refused (`405 Method Not Allowed`) to prevent cross-site GET login-CSRF and ticket leakage in URLs/referrers/logs.
  - Enforces exact browser `Origin` + `Sec-Fetch-Site: same-origin` against the required `ui_proxy_origin` in `AifmConfigV1`, isolating workspaces from the admin hostname and rejecting workspace `Host` on `/auth/*` and `/api/v1/human/*`. There is no fallback to the dashboard origin.
  - Consumes `ticket` atomically once, sets `Set-Cookie: __Secure-aiguard_ws_ui=<token>; Path=/ui-proxy/workspaces/{workspace_id}; Secure; HttpOnly; SameSite=Strict; Max-Age=28800`, and responds `200 OK` JSON.
- Replay or expiration -> `401 Unauthorized`. Wrong `workspace_id`, origin mismatch, or paused/killed workspace -> `403 Forbidden`.
- WebSocket upgrades (`Sec-Fetch-Mode: websocket`) require the same exact `Origin` and `Sec-Fetch-Site: same-origin` (anti-CSWSH).

### 3.2 Signed Identity Headers for `unleash-web` (Mandat 42 Verification Spec)

AI-Guard strips ALL incoming `Cookie`, `Authorization`, `Host`, and client-supplied `x-aiguard-*` headers before injecting these 7 headers on every forwarded HTTP request, SSE connection, and WebSocket upgrade:

- `x-aiguard-tenant-id`: canonical UUID string
- `x-aiguard-owner-principal`: owner principal string
- `x-aiguard-owner-display-name`: human display name
- `x-aiguard-workspace-id`: canonical UUID string
- `x-aiguard-generation`: unsigned decimal integer (`u64`)
- `x-aiguard-auth-ts`: Unix seconds (`i64`)
- `x-aiguard-auth-sig`: lowercase hex `HMAC-SHA256(key, canonical_message)`

Where `key` is the 32-byte key mounted read-only (`0400`) at `/run/secrets/ui-proxy-hmac.key` (hex-encoded file) and `canonical_message` is:

```text
"aiguard.ui_proxy.identity.v1\0"
  || tenant_id || "\n"
  || owner_principal_id || "\n"
  || owner_display_name || "\n"
  || workspace_id || "\n"
  || generation || "\n"
  || ts_unix
```

`unleash-web` MUST verify `x-aiguard-auth-sig` in constant time, reject timestamps older than ±60 s, and attribute all actions to `(x-aiguard-tenant-id, x-aiguard-owner-principal)`.

### 3.3 Environment Injected Into Confined Worker (Zero-Secret)

`UNLEASH_MODE=persistent_confined_ui`, `UNLEASH_WEB_BASE_PATH=/ui-proxy/workspaces/<workspace_id>`, `UNLEASH_WEB_PORT=<port>`, `UNLEASH_STATE_DIR=/workspace/.unleash-state`, `UNLEASH_GUARD_URL`, `UNLEASH_GUARD_MODE=required_fail_closed`, `UNLEASH_C14_RELAY_URL`, `UNLEASH_MODEL_PROFILE`, optional `UNLEASH_RETURN_URL`, `AIGUARD_WORKSPACE_ID`, `AIGUARD_TENANT_ID`, `AIGUARD_OWNER_PRINCIPAL_ID`, `AIGUARD_PROXY_AUTH_KEY_FILE=/run/secrets/ui-proxy-hmac.key`, `TMPDIR=/tmp`.

---

## 4. Dashboard Human Control Routes

- `GET /api/v1/human/persistent-workspaces` — returns workspaces scoped to the authenticated human's tenant (filtered to `owner_principal_id` in personal mode; full tenant in `Administration` mode; empty list when Mode 2 is inactive).
- `POST /api/v1/human/persistent-workspaces/{workspace_id}/pause` — pauses a running workspace (requires `StopSession` or `Administration`, re-verifies active context before mutating).
- `POST /api/v1/human/persistent-workspaces/{workspace_id}/kill` — activates live Kill-Switch (revokes UI sessions/WebSockets and destroys container/Pod).

The Sessions view separates **Control state / État du contrôle** from
**Runtime observation / Observation moteur**. Durable rereads display
**Unknown / Inconnue**, including for `PAUSED` or `KILLED` control states.
An unsuccessful pause or kill never produces a confirmed-stop message and
leaves the displayed runtime observation unknown; the stop can be retried.
