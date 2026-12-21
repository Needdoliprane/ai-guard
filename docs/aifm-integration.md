# AIFM-023 Integration (Kubernetes, Unleash) and Dual-Mode Deployment

[English](aifm-integration.md) · [Français](aifm-integration.fr.md) · [Example `AifmConfigV1`](examples/aifm-config.example.json)

Maintainer decision dated 2 December 2026 (ticket `AIFM-023`), updated with `fable-audit-1` / `12-B` security and contract remediation and `ADR 0011` (`worker-missions.v2`). **Canonical product contract and architecture specification.** It defines ai-guard's dual deployment model from the single Rust binary `agentsandbox` (Mode 1 Standalone and Mode 2 AIFM Component on Kubernetes), all **10** core `AIFM-023` installation-scoped machine control routes (extended with `ADR 0011` suspend/resume, warm-pool, and egress evaluation routes in [`AIFM_031_HANDOFF.md`](engineering/AIFM_031_HANDOFF.md)), closed JSON schemas and error envelopes, `AifmConfigV1` configuration, strict policy decoupling from human `--policy`, privilege ceiling vs Kubernetes Job builder enforcement, the **6** canonical resource profiles (`j05`, `readiness-probe`, `bootstrap-abc-v1`, `worker-v2`, `worker-v2-j05`, `worker-v2-web`), startup/audit integrity, AIFM C12 and Unleash interoperability, and the strict boundary between local loopback mocked tests and real-cluster qualification.

This specification states contracts and invariants; documentation alone never proves test execution or live-cluster qualification. Gate **G11 remains explicitly `BLOCKED`** until real Kubernetes + gVisor + CNI + live cross-machine AIFM C12 / Unleash qualification is executed and recorded in [VALIDATION.md](engineering/VALIDATION.md).

Related references:
- [Development guidelines](../AGENTS.md)
- [Public executable `AifmConfigV1` example](examples/aifm-config.example.json)
- [Architecture contract — Standalone / AIFM duality](engineering/ARCHITECTURE_CONTRACT.md#dualité-de-déploiement--standalone-local-et-composant-aifm-aifm-023)
- [Maintainer decision of 2 December 2026](engineering/DECISIONS.md#2-décembre-2026--intégration-aifm-023-kubernetes-unleash-et-dualité-standalone--composant-aifm)
- [API contract — Mode 2 AIFM routes](api.md#mode-2--contrôle-machine-aifm-par-installation--aifm-023)
- [AIFM-023 acceptance matrix](engineering/TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation)
- [Production readiness gates (G11)](engineering/PRODUCTION_READINESS.md)
- [AIFM-023 handoff return sheet](engineering/AIFM_023_HANDOFF_RETURN.md)

## Dual-Mode Deployment from a Single Binary (`agentsandbox`)

ai-guard runs in **two explicit modes** served by the **same Rust binary** (`agentsandbox`), preserving every V1 invariant of safety, multi-tenant isolation, durability, and mandatory audit. No product fork, separate feature-gated product branch, or Mode 1 regression is permitted.

| Dimension | Mode 1 — Standalone (autonomous local workstation / owned V1) | Mode 2 — AIFM Component (`AIFM-023`, Kubernetes & Unleash) |
|---|---|---|
| Activation | Default whenever `--aifm-config` is omitted (`GatewayState.aifm == None`) | Explicit opt-in at gateway startup via `--aifm-config <path>` |
| External dependencies | **Zero dependency on AIFM or Kubernetes** | Kubernetes API (`batch/v1`, `core/v1`, `node.k8s.io/v1`, `networking.k8s.io/v1`), AIFM C12 & Unleash interoperability |
| Storage | V1 `owned_sources`: SQLite Store15/16 or MySQL owned 14/15 (**100% unchanged**, zero DDL edits) | Dedicated Mode 2 companion SQLite store (`<state_dir>/aifm_control.sqlite`); Store15/16 remains strictly untouched |
| Policy authority | Operator `--policy` used by human `owned_sources` launches | Isolated `LivePolicyHandle` owned exclusively by `AifmService`; **never replaces or alters human `--policy`** |
| Identity | Offline local named human identity or optional public OIDC PKCE S256; owned broker binding | Dedicated machine credentials bound to served `(tenant_id, installation_id)` with closed roles `read`, `policy_admin`, `mission_operator` |
| HTTP surface | Owned V1 API and 360° dashboard; all `/api/v1/installations/...` paths return a **uniform opaque `404` across all HTTP methods with no `Allow` header** | Serves all **35** machine control endpoints (**29** path templates) under `/api/v1/installations/{installation_id}/...` (10 core `AIFM-023` + 8 `ADR 0011` suspend/resume, warm-pool, and egress evaluation + 4 browser egress permits + 11 `aifm.persistent-workspace.v1` endpoints and 2 business workspace operations, plus `GET/POST /ui-proxy/workspaces/{workspace_id}/*` strictly on a dedicated `ui_proxy_origin` distinct from `oidc.web_origin` — never served on the admin origin, `OPUS-033`) with no `/api/...` alias |
| Execution runtime | Local Docker, rootless Podman, or explicit fail-closed Mode 1 Kubernetes (`--runtime kubernetes`) | Kubernetes `batch/v1` Job + `core/v1` Pod + gVisor/Kata `RuntimeClass` & `j05` `NetworkPolicy` preflight + cluster-side Warm-Pool controller (`agentsandbox kubernetes warm-pool-controller`) |

### Reading the warm-pool manager report

When reconciling with `--state-dir`, `virgin_pods_registered` counts unassigned Pods in the manager queue. The manager receives Pod names and UIDs without Kubernetes readiness conditions, so `virgin_pods_ready` is `null`. A full queue can limit further creation even while readiness is unknown. Check the Pods’ Ready conditions before reporting available capacity.

### Shared Invariants, Mode 1 Non-Regression, and Strict Policy Decoupling

- **Closed by default in Mode 1**: when `--aifm-config` is omitted, `GatewayState.aifm` is `None`, no Kubernetes client is constructed, no Mode 2 companion SQLite database is opened, and every request targeting `/api/v1/installations/...` — regardless of HTTP method (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`, etc.) — returns a **uniform opaque `404 NOT_FOUND`** with **no `Allow` header** and zero side effects.
- **Strict policy decoupling (`12B-001` / `11-050`)**: Mode 2 AIFM machine policies published and activated by `policy_admin` live exclusively inside `AifmService`'s own `LivePolicyHandle`. Activating or mutating an AIFM policy **never replaces, overwrites, or alters** the gateway's `--policy` used by human `owned_sources` launches. Human and machine policy planes remain strictly decoupled.
- **Strict storage isolation**: Mode 2 persists policy revisions, CAS activations, mission decisions, pre-CREATE intentions, Kubernetes observations, admission views, and cleanup receipts inside its own private companion SQLite store (`<state_dir>/aifm_control.sqlite`, `0700` directory, `0600` single-link regular file, `O_NOFOLLOW`, `WAL`, `synchronous=FULL`, `foreign_keys=ON`, `trusted_schema=OFF`). Zero tables, columns, or DDL migrations are added to Store15/16 or MySQL owned 14/15.
- **Explicit startup opt-in**: Mode 2 is never enabled by an HTTP header, query parameter, JSON field, ambient `kubeconfig`, or environment auto-discovery.
- **Preserved V1 invariants**: zero secrets in workers, zero engine socket in application containers, zero reintroduction of retired legacy `runner`/`viewer` credentials, fail-closed on unavailable audit/store/policy/qualification, and strict separation between request, decision, intention, observed execution, and confirmed cleanup.

## Mode 2 Machine Identity and Trust Boundaries

Mode 2 endpoints authenticate callers using **dedicated, bounded machine bearer credentials**, distinct from local/OIDC human identities and distinct from the retired legacy `runner`/`viewer` technical credentials removed by the [29 November 2026 decision](engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright).

### Scoped Machine Roles

Every credential declared in `--aifm-config` must match the single served `(tenant_id, installation_id)` configured at top level (mismatched credentials are refused at startup), load its bearer token strictly from a private `0600` `token_file` (never inline `token`), bind a non-nil `principal_id`, and hold exactly one closed role (`snake_case` in config JSON):

| Role (`role` in config) | Allowed endpoints under `/api/v1/installations/{installation_id}` | Explicitly forbidden |
|---|---|---|
| `read` (`Read`) | `GET /policy-revisions/{revision}`, `GET /policy-activations/{operation_id}`, `GET /policy-observation`, `GET /mission-operations`, `GET /mission-operations/{operation_id}`, `GET /missions/{mission_id}/admission`, `GET /warm-pool/status` | All policy writes/activations; all mission submissions, cancellations, suspensions, resumes, and removals; all warm-pool mutations and egress evaluations |
| `policy_admin` (`PolicyAdmin`) | `PUT /policy-revisions/{revision}`, `GET /policy-revisions/{revision}`, `POST /policy-activations`, `GET /policy-activations/{operation_id}`, `GET /policy-observation` | All mission reads, admissions, submissions, cancellations, and removals; all warm-pool and egress evaluation endpoints; **never mutates human `--policy`** |
| `egress_mediator` (`EgressMediator`) | `POST /egress/mediated-connect`, `POST /egress/browser-evaluate` (strict mandatory `pod_uid` matching active `worker-v2-web` binding) | All policy, mission, warm-pool, permit mutation, and workspace endpoints (`403 FORBIDDEN`) |
| `mission_operator` (`MissionOperator`) | `GET /policy-observation`, `POST /mission-operations`, `GET /mission-operations`, `GET /mission-operations/{operation_id}`, `GET /missions/{mission_id}/admission`, `POST /mission-operations/{operation_id}/cancel`, `POST /mission-operations/{operation_id}/remove`, `POST /mission-operations/{operation_id}/suspend-for-approval`, `POST /mission-operations/{operation_id}/resume`, `GET /warm-pool/status`, `POST /warm-pool/virgin-pods`, `POST /warm-pool/claim`, `POST /warm-pool/pods/{pod_uid}/terminate`, `POST /egress/browser-evaluate`, `POST /egress/mediated-connect`, `POST /egress/c12-evaluate`, `POST /data-workspaces/{data_workspace_id}/kill-switch` | All policy revision reads/writes and policy activation reads/writes |

### Trust Boundary Rules

1. **Authentication before parsing**: across all 35 Mode 2 routes, bearer extraction, constant-time SHA-256 credential matching, and optional per-credential mTLS client identity pinning (`mtls_allowed_identities`, validated against `PeerClientCert` using typed prefixes `spiffe://`/`uri:`/`dns:`/`cn:`/`sha256:`) execute **before** path-parameter validation and before reading or deserializing request bodies. Missing, malformed, unknown, or duplicate `Authorization` headers return `401 UNAUTHORIZED`; missing or mismatched mTLS client certificates when `mtls_allowed_identities` is non-empty return `403 FORBIDDEN`.
2. **Server-enforced scope and role checks**: `(tenant_id, installation_id, principal_id, role)` come exclusively from the authenticated server-side credential. Forbidden identity/role override headers (`tenant`, `tenant_id`, `x-tenant-id`, `credential_role`, `x-credential-role`) are rejected (`400 INVALID_REQUEST`). Cross-tenant or wrong `{installation_id}` path/body attempts, insufficient roles, `administrator_id != principal_id`, expired missions, unapproved image digests, and policy privilege ceiling violations return **`403 FORBIDDEN`**.
3. **Rate-capped refusal auditing (`11-008`) and durable audit before effect**: `401 UNAUTHORIZED` and `403 FORBIDDEN` refusals as well as every egress evaluation (`browser-evaluate`, `c12-evaluate`) are durably persisted in `aifm_audit_events` (scrubbed by `Redactor`) before returning; browser egress permits supplied in the request body are verified server-side against the durable SQLite `browser_egress_permits` table (forged body permits are denied fail-closed). `browser-evaluate` and `c12-evaluate` are decision points only (no off-pod enforcement proxy is deployed yet; C12 enforces its own relay controls directly).
4. **Worker isolation**: no Mode 2 machine credential (`read`, `policy_admin`, `mission_operator`), no Kubernetes API credential, and no ai-guard control secret is ever injected into a worker Pod (neither via env vars, argv, nor mounted Secret/ConfigMap). Every configured bearer token is registered in the gateway `Redactor` and zeroized on drop (`zeroize`).
5. **No privilege bridge**: Mode 2 machine credentials grant zero access to `/api/v1/human/*`, the 360° dashboard, or Standalone broker routes. Conversely, human local/OIDC credentials grant zero access to the 35 Mode 2 machine routes.
6. **Closed wire framing**: every Mode 2 endpoint rejects unexpected query strings (`400 INVALID_REQUEST`), enforces strict `Content-Type: application/json` on mutations, rejects duplicate JSON keys at any depth, caps JSON nesting depth (`32`), enforces closed `#[serde(deny_unknown_fields)]` DTOs, bounds request body upload time (`408 REQUEST_TIMEOUT` on slow body), caps `Content-Length` / body size (`413 PAYLOAD_TOO_LARGE` above `64 KiB` on control routes or `2 MiB` on `PUT /policy-revisions/{revision}`), and applies per-credential concurrency limits (`429 TOO_MANY_REQUESTS`).

## Mode 2 HTTP Control Plane — All 35 Endpoints (29 Path Templates)

All **35** endpoints below (**10** core `AIFM-023` + **8** `ADR 0011` suspend/resume, warm-pool, and egress evaluation + **4** browser egress permits + **11** `aifm.persistent-workspace.v1` persistent workspace endpoints and **2** business workspace operations, covering all **16** official `c12-orchestrator` C12 channels) are served exclusively under `/api/v1/installations/{installation_id}` when the gateway starts with `--aifm-config <path>`. No `/api/...` alias is exposed. The permitted query parameters are `?limit=&cursor=&mission_id=` on `GET /egress/browser-permits` (`CDX-GUARD-024`) and `?data_workspace_id=` on `GET /mission-operations` and `GET /persistent-workspaces`. Unexpected query parameters return `400 INVALID_REQUEST`. `AifmConfigV1` also supports optional `warm_pool`, `persistent_workspaces` (`docker` with required `runtime` `runsc`/`kata*`, `kubernetes` with `runtime_class_name` `gvisor`/`kata*`; `runc` refused), and mandatory `egress_policy` (`c12_control_endpoint` fail-closed). Companion SQLite format is `AIFM_SCHEMA_VERSION = 2` (pre-V1 `user_version = 1` files are refused read-only without modifying disk bytes, `CDX-GUARD-022`).

| # | Method & path under `/api/v1/installations/{installation_id}` | Allowed roles | Request / Response schema | Key HTTP statuses |
|---|---|---|---|---|
| 1 | `PUT /policy-revisions/{revision}` | `policy_admin` | `ai-guard.policy-revision-request.v1` -> `ai-guard.policy-revision-observation.v1` | `201`, `200` (replay), `400`, `403`, `409`, `413` |
| 2 | `GET /policy-revisions/{revision}` | `read`, `policy_admin` | (none) -> `ai-guard.policy-revision-observation.v1` | `200`, `400`, `403`, `404`, `503` |
| 3 | `POST /policy-activations` | `policy_admin` | `ai-guard.policy-activation-request.v1` -> `ai-guard.policy-activation-observation.v1` | `200`, `400`, `403`, `404`, `409`, `503` |
| 4 | `GET /policy-activations/{operation_id}` | `read`, `policy_admin` | (none) -> `ai-guard.policy-activation-observation.v1` | `200`, `400`, `403`, `404`, `503` |
| 5 | `GET /policy-observation` | `read`, `policy_admin`, `mission_operator` | (none) -> `ai-guard.policy-observation.v1` | `200`, `400`, `403`, `503` |
| 6 | `POST /mission-operations` | `mission_operator` | `ai-guard.mission-operation-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (replay), `400`, `403`, `409`, `429`, `503` |
| 7 | `GET /mission-operations/{operation_id}` | `read`, `mission_operator` | (none) -> `ai-guard.mission-observation.v1` | `200`, `400`, `403`, `404`, `503` |
| 8 | `GET /missions/{mission_id}/admission` | `read`, `mission_operator` | (none) -> `ai-guard.mission-admission.v1` | `200`, `400`, `403`, `404`, `503` |
| 9 | `POST /mission-operations/{operation_id}/cancel` | `mission_operator` | `ai-guard.mission-cancel-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (replay), `400`, `403`, `404`, `409`, `503` |
| 10 | `POST /mission-operations/{operation_id}/remove` | `mission_operator` | `ai-guard.mission-remove-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (replay), `400`, `403`, `404`, `409`, `503` |
| 11 | `POST /mission-operations/{operation_id}/suspend-for-approval` | `mission_operator` | `ai-guard.mission-suspend-for-approval-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (replay), `400`, `403`, `404`, `409`, `503` |
| 12 | `POST /mission-operations/{operation_id}/resume` | `mission_operator` | `ai-guard.mission-resume-request.v1` -> `ai-guard.mission-observation.v1` | `202`, `200` (replay), `400`, `403`, `404`, `409`, `503` |
| 13 | `GET /warm-pool/status` | `read`, `mission_operator` | (none) -> `WarmPoolStatusSnapshotV1` | `200`, `400`, `403`, `503` |
| 14 | `POST /warm-pool/virgin-pods` | `mission_operator` | `VirginPodCandidateV1` -> `{ pod_uid, state }` | `201`, `400`, `403`, `409`, `429`, `503` |
| 15 | `POST /warm-pool/claim` | `mission_operator` | `AttemptBindingV1` (optional `data_workspace_id` + `X-AIGuard-Data-Workspace-Id`, required when `require_data_workspace = true`) -> `WarmPoolClaimReceiptV1` | `200`, `400`, `403`, `404`, `409`, `503` |
| 16 | `POST /warm-pool/pods/{pod_uid}/terminate` | `mission_operator` | `WarmPoolTerminateRequestV1` -> `{ pod_uid, state, destroyed_confirmed }` | `200`, `400`, `403`, `404`, `409`, `503` |
| 17 | `POST /egress/browser-evaluate` | `mission_operator`, `egress_mediator` | `BrowserEgressEvaluateRequestV1` -> `BrowserEgressDecisionV1` (requires active `worker-v2-web`; mandatory `pod_uid` for `egress_mediator`) | `200`, `400`, `403`, `503` |
| 17b | `POST /egress/mediated-connect` | `egress_mediator`, `mission_operator` | `MediatedConnectRequestV1` (`pod_uid`, `target_url`, `resolved_ips`) -> `MediatedConnectDecisionV1` (`allowed`, `pinned_resolved_ips`, `permit_expires_at_ms`; derives mission/attempt/profile/permits server-side, ADR 0001 / OPUS-031) | `200`, `400`, `403`, `503` |
| 18 | `POST /egress/c12-evaluate` | `mission_operator` | `C12EgressEvaluateRequestV1` -> `BrowserEgressDecisionV1` | `200`, `400`, `403`, `503` |
| 19 | `POST /egress/browser-permits` | `mission_operator` | `IssueBrowserEgressPermitRequestV1` -> `DurableConnectPermitV1` (`mission_kind == "web_research"` strictly enforced, anti-SSRF, port/TTL ceilings, active mission binding, audit before effect) | `201`, `400`, `403`, `409`, `503` |
| 20 | `GET /egress/browser-permits` | `read`, `mission_operator` | Optional `?limit=&cursor=&mission_id=` (`deny_unknown_fields`) -> `BrowserEgressPermitListResponseV1` (`next_cursor` pagination) | `200`, `400`, `403`, `503` |
| 21 | `GET /egress/browser-permits/{permit_id}` | `read`, `mission_operator` | (none) -> `DurableConnectPermitV1` (exact receipt lookup by ID) | `200`, `400`, `403`, `404`, `503` |
| 22 | `DELETE /egress/browser-permits/{permit_id}` | `mission_operator` | (none) -> `BrowserEgressPermitRevokeResponseV1` (durable revocation audited before effect; `404` on unknown ID without spurious audit) | `200`, `400`, `403`, `404`, `503` |
| 23–33 | `/persistent-workspaces` (`POST`, `GET`), `/persistent-workspaces/{workspace_id}` (`GET`, `DELETE`), `/persistent-workspaces/{workspace_id}/{start,resume,pause,sleep,checkpoint,ui-ticket,kill}` (`POST`) | `read` (`GET` only), `mission_operator` (`GET`/`POST`/`DELETE`) | `aifm.persistent-workspace.v1` (see [`PERSISTENT_WORKSPACES_V1.md`](engineering/PERSISTENT_WORKSPACES_V1.md)) | `200`, `201`, `400`, `403`, `404`, `409`, `503` |
| 34 | `GET /mission-operations` | `read`, `mission_operator` | Optional `?data_workspace_id=` filter → list of `MissionObservationV1` (up to 200 entries) | `200`, `400`, `403`, `503` |
| 35 | `POST /data-workspaces/{data_workspace_id}/kill-switch` | `mission_operator` | Optional `DataWorkspaceKillSwitchRequestV1` → `DataWorkspaceKillSwitchResponseV1` | `200`, `400`, `403`, `503` |

> **Authoritative server-side egress policy (`AUD-GUARD-005` / Arbitration A18)**: `AifmConfigV1` **requires** an authoritative `egress_policy` during JSON decoding with a validated `c12_control_endpoint` (`host`, `port`, `pinned_ca_sha256`, `pinned_ips`). `POST /egress/browser-evaluate`, `POST /egress/c12-evaluate`, and `POST /egress/browser-permits` fail closed (`503`) if unconfigured, reject caller-supplied C12 endpoint divergence (`403`), derive the authoritative `(operation_id, pod_uid)` from active non-terminal `mission_operations` (blocking omission bypass of `WorkerEgress` kill-switches), and enforce `mission_kind == "web_research"` on every persisted browser permit (`AUD-GUARD-003`). `browser-evaluate` and `c12-evaluate` currently have no deployed off-pod policy enforcement point (C12 enforces its own relay admission); `worker-v2-web` therefore fails closed (`503 SANDBOX_NOT_QUALIFIED`, `reason: "web_egress_mediator_unavailable"`) until an off-pod mediator is wired (OPUS-031). Warm-pool virgin-pod admissions via `POST /warm-pool/virgin-pods` are audited with `"attestation_source": "caller_declared_unobserved"`.
>
> **Persistent workspaces concurrency & precision (`aifm.persistent-workspace.v1`)**: `POST /persistent-workspaces/{workspace_id}/start` (and `/resume`) allows `PROVISIONING`/`PAUSED` workspaces, rejects `RUNNING`/`KILLED` or overlapping starts on the same service instance with `409 Conflict` before contacting the runtime backend, preserves exact millicore CPU (`0.256` / `256m`) and memory (`1152 MiB`) across Docker, Kubernetes, and the dashboard, and confirms UI revocation both before and after durable commit. Dashboard pause/kill actions verify matching `workspace_id` and `volume_removed` receipts and refresh durable state on backend failure.
>
> **Business Workspace Scoping (`ovpt.workspaces.v1`, Mandat 54)**: Ephemeral runs (`POST /mission-operations`), persistent workspaces (`POST /persistent-workspaces`), UI proxy tickets (`/ui-proxy/workspaces/{workspace_id}/*`), GuardPort v1.1 (`POST /v1/evaluate`, `POST /v1/revocations`), signed audit events, and `ovtp-logging` NDJSON logs support an immutable `(tenant_id, data_workspace_id, data_workspace_slug)` binding (`data_workspace_id` UUID, optional by default, mandatory when `require_data_workspace = true` in `AifmConfigV1`, distinct from `workspace_id` / `AIGUARD_WORKSPACE_ID`). Cross-workspace commands (`resume`, `cancel`, `suspend-for-approval`, `pause`, `checkpoint`, `ui-ticket`, `exchange`, `kill`) return `403 FORBIDDEN` even for the same user in the same tenant. Container/Pod runtimes receive `AIGUARD_DATA_WORKSPACE_ID`, `AIGUARD_DATA_WORKSPACE_SLUG`, and the `ovpt.io/data-workspace-id` label; the UI Proxy forwards HMAC-signed `X-AIGuard-Data-Workspace-Id`. Scoped Kill-Switch (`POST /api/v1/installations/{installation_id}/data-workspaces/{data_workspace_id}/kill-switch`, `POST /api/v1/human/data-workspaces/{data_workspace_id}/kill-switch`, or GuardPort `subject_kind = "data_workspace"`) immediately cuts WebSockets/SSE and ephemeral runs for the revoked workspace without affecting sibling workspaces in the same tenant. Per-workspace concurrency/sandbox quotas (`max_active_missions_per_data_workspace`, `max_persistent_workspaces_per_data_workspace`, `data_workspace_quotas`) are bounded by the global tenant quota, and list endpoints accept `?data_workspace_id=<uuid>`.

The UI proxy signs a linked workspace identity with `aiguard.ui_proxy.identity.v2`, including the business workspace UUID. An unlinked workspace uses `aiguard.ui_proxy.identity.v1`.

### 1. `PUT /api/v1/installations/{installation_id}/policy-revisions/{revision}`

- **Required role**: `policy_admin`. Body cap: `2 MiB` (`MAX_POLICY_REVISION_BYTES`).
- **Closed request (`ai-guard.policy-revision-request.v1`)**: `schema_version`, `operation_id` (non-nil UUID), `revision` (positive integer `1..=i64::MAX`, matching path `{revision}`), `content_base64` (strict canonical standard Base64, `<= 512 KiB`, decoded policy `<= 256 KiB`), `content_sha256` (`sha256:<64 lowercase hex>`), `profile` (valid identifier), `administrator_id` (non-nil UUID matching credential `principal_id`).
- **Closed response (`ai-guard.policy-revision-observation.v1`)**: `schema_version`, `operation_id`, `revision`, `content_sha256`, `administrator_id`, `profile`, `state` (`"stored"`), `replayed` (`bool`, `false` on first store, `true` on idempotent replay), `observed_at` (Unix timestamp `i64`).
- **Server-side checks**:
  1. Strict canonical Base64 decode (round-trip re-encode must match `content_base64`) and independent canonical SHA-256 verification against `content_sha256` (`400 INVALID_REQUEST` on mismatch).
  2. Strict policy grammar and privilege-ceiling validation via `Policy::parse_strict_aifm` (`400 INVALID_REQUEST` on syntax/schema violation; `403 FORBIDDEN` on privilege ceiling violation, with refusal audited).
- **Idempotence & conflict semantics**:
  - First durable persistence of `{revision}`: **`201 Created`**.
  - Idempotent replay for the **same `{revision}` and same canonical `content_sha256`** (including when re-submitted with a different `operation_id`): **`200 OK`** returning the stored revision observation without duplicate writes.
  - Same `{revision}` with divergent content/digest (or reusing an existing `operation_id` on a different revision): **`409 CONFLICT`**, never overwriting the stored revision.

### 2. `GET /api/v1/installations/{installation_id}/policy-revisions/{revision}`

- **Required roles**: `read` or `policy_admin` (`mission_operator` receives `403 FORBIDDEN`).
- **Response**: `200 OK` with `ai-guard.policy-revision-observation.v1` for the stored revision, or `404 NOT_FOUND` if absent.

### 3. `POST /api/v1/installations/{installation_id}/policy-activations`

- **Required role**: `policy_admin`.
- **Closed request (`ai-guard.policy-activation-request.v1`)**: `schema_version`, `operation_id` (non-nil UUID), `revision` (`>= 1`), `content_sha256` (`sha256:<64 hex>`), `expected_generation` (**starts at `1`, NEVER `0`**, because the seeded initial policy occupies generation `1`), `administrator_id` (matching credential `principal_id`).
- **Closed response (`ai-guard.policy-activation-observation.v1`)**: `schema_version`, `operation_id`, `revision`, `content_sha256`, `administrator_id`, `expected_generation`, `state` (`"activated"`), `instance_id` (gateway process UUID), `policy_generation` (`expected_generation + 1` on fresh activation), `activated_at` (Unix `i64`), `observed_at` (Unix `i64`).
- **CAS atomicity & safe idempotent replay**:
  1. A durable `IMMEDIATE` transaction in `aifm_control.sqlite` verifies that `{revision}` exists, its stored digest equals `content_sha256`, and `aifm_meta.active_policy_generation == expected_generation`.
  2. Advances `active_policy_generation = expected_generation + 1`, sets `active_policy_source = "api"`, persists the activation row and audit event, and commits.
  3. Only after durable commit does `AifmService` atomically swap its **isolated** `LivePolicyHandle` (`ArcSwap`) — never touching the gateway's human `--policy`.
  4. **Safe idempotent replay (`200 OK`)**: replaying a previously recorded activation `operation_id` with identical parameters returns the recorded `PolicyActivationObservationV1` (`200 OK`) **without downgrading** the currently live active policy if a newer generation has already been activated.
  5. Unknown revision returns `404 NOT_FOUND`; stale `expected_generation`, digest mismatch, or divergent payload for an existing `operation_id` returns `409 CONFLICT`.

### 4. `GET /api/v1/installations/{installation_id}/policy-activations/{operation_id}`

- **Required roles**: `read` or `policy_admin` (`mission_operator` receives `403 FORBIDDEN`).
- **Response**: `200 OK` with `ai-guard.policy-activation-observation.v1`, or `404 NOT_FOUND` if absent.

### 5. `GET /api/v1/installations/{installation_id}/policy-observation`

- **Required roles**: `read`, `policy_admin`, or `mission_operator`.
- **Closed response (`ai-guard.policy-observation.v1`)**:
  - `schema_version`: `"ai-guard.policy-observation.v1"`
  - `installation_id`: authenticated installation UUID
  - `revision`: active policy revision (`u64`, `>= 1`)
  - `content_sha256`: canonical `"sha256:<64 hex>"` of the active policy
  - `policy_generation`: monotonic active generation (`u64`, `>= 1`)
  - `durable_policy_generation`: generation recorded in the companion SQLite store. The response includes this field only when `replica_divergent` is true.
  - `observed_at`: Unix timestamp (`i64`) of the live in-memory observation
  - `instance_id`: unique UUID generated per live gateway process instance
  - `freshness_window_seconds`: configured freshness window (`1..=300`)
  - `fresh`: boolean verifying `observed_at <= now` and `now - observed_at <= freshness_window_seconds`
  - `replica_divergent`: boolean indicating any mismatch between `LivePolicyHandle`, `aifm_meta` in `aifm_control.sqlite`, or (when `active_policy_source == "file"`) the watched policy file on disk
- **Fail-closed gate**: whenever `fresh == false` or `replica_divergent == true`, every new `POST /mission-operations` is refused with `503 POLICY_DIVERGENT` (`retryable: true`) before touching Kubernetes.

### 6. `POST /api/v1/installations/{installation_id}/mission-operations`

- **Required role**: `mission_operator`.
- **Closed request (`ai-guard.mission-operation-request.v1`)**:
  - `schema_version`: `"ai-guard.mission-operation-request.v1"`
  - `operation_id`: canonical non-nil UUID
  - `mission` (`MissionAssignmentV1`): `mission_id`, `tenant_id`, `project_id`, `run_id`, `attempt_id`, `generation` (`>= 1`), `workflow` (valid name), `revision` (`>= 1`), `installation_id`, `policy_digest` (`sha256:<64 hex>`), `image_digest` (`sha256:<64 hex>`), `expires_at` (positive Unix `i64`)
  - `workflow_digest`: `sha256:<64 hex>`
  - `expected_policy_generation`: positive integer (`>= 1`)
  - `profile`: strictly one of the 6 canonical profiles (`"j05"`, `"readiness-probe"`, `"bootstrap-abc-v1"`, `"worker-v2"`, `"worker-v2-j05"`, `"worker-v2-web"`)
  - `source_commit`: 40 lowercase hex Git commit SHA
- **Fail-closed admission chain (before any Kubernetes CREATE)**:
  1. Verifies `mission.installation_id` matches the authenticated credential and `mission.tenant_id` is authorized (`mission.tenant_id == cred.tenant_id`, or `mission.tenant_id` is in `allowed_tenant_ids` when authenticated with the primary-tenant credential; if `x-aiguard-tenant-id` is also sent, it must match `mission.tenant_id`; `403 FORBIDDEN` + audited refusal on mismatch).
  2. Checks idempotent replay of `operation_id` by canonical JSON SHA-256: exact match reconciles and returns `200 OK` without creating a second Job; divergent payload returns `409 CONFLICT`.
  3. Verifies `now < mission.expires_at` (`403 FORBIDDEN` if expired).
  4. Validates `profile` is one of the 6 canonical profiles (`400 INVALID_REQUEST` otherwise) and verifies `mission.image_digest` is present in `kubernetes.allowed_images` (`403 FORBIDDEN` otherwise).
  5. Evaluates active AIFM policy state: `fresh == false` or `replica_divergent == true` -> `503 POLICY_DIVERGENT` (`retryable: true`); mismatch on `expected_policy_generation` or `mission.policy_digest` -> `409 CONFLICT`.
  6. **Sandbox qualification preflight**: verifies `node.k8s.io/v1` `RuntimeClass` (mandatory `gVisor` for `j05`; mandatory allowlisted `gVisor`/`Kata` handler for `worker-v2*`), verified `NetworkPolicy` in the target namespace (deny-all for `j05`; default-deny or closed C12 policy with zero wildcard egress and zero public `ipBlock` for `worker-v2*`, modeling Pod labels including `ovpt.io/data-workspace-id`, where an `ipBlock` wider than `/24` IPv4 or `/64` IPv6 counts as wildcard; homelab overlays provide `components/aifm-worker-v2-egress`), plus `worker_mtls_secret_name`, `egress_policy.c12_control_endpoint`, and non-K8s-API `projected_token_audience` for `worker-v2*`. `worker-v2-web` is currently refused fail-closed (`web_egress_mediator_unavailable`) until an off-pod web egress mediator is wired. Any missing, mismatched, wildcard, or deleting qualification object fails closed with **`503 SANDBOX_NOT_QUALIFIED` (`retryable: false`)** and **0 Job created**. Transient Kubernetes API transport/busy errors return **`503 SERVICE_UNAVAILABLE` (`retryable: true`)**.
  7. Re-checks `now < mission.expires_at` after async preflight.
  8. **Durable pre-CREATE reservation & quota**: atomically reserves `max_active_missions` quota (`429 QUOTA_EXCEEDED`, `retryable: true` when saturated) and persists the deterministic Job name (`aig-m-<24 hex>`) inside `aifm_control.sqlite` **before** issuing `POST /apis/batch/v1/namespaces/{ns}/jobs?fieldValidation=Strict`.
- **Outcomes**: `202 Accepted` on created Job (returning `ai-guard.mission-observation.v1`), `200 OK` on exact replay, `409 CONFLICT` on divergent payload/policy, `429 QUOTA_EXCEEDED` (`retryable: true`), `503 SANDBOX_NOT_QUALIFIED` (`retryable: false`), or `503 SERVICE_UNAVAILABLE` (`retryable: true`, leaving the pre-CREATE intention durably reconcilable without ever creating a duplicate Job).

### 7. `GET /api/v1/installations/{installation_id}/mission-operations/{operation_id}`

- **Required roles**: `read` or `mission_operator`.
- **Closed response (`ai-guard.mission-observation.v1`)**: `schema_version`, `operation_id`, `admission_id`, `accepted`, `state` (`accepted` | `pod_observed` | `refused` | `failed` | `cancelled` | `removed`), `generation`, `policy_generation`, `cluster_id`, `namespace`, `job_name`, `job_uid` (nullable), `pod_name` (nullable), `pod_uid` (nullable), `pod_replacement_detected`, `identity` (nullable `WorkloadIdentityV1`), `observed_at` (Unix `i64`), `mission`, `tenant_id`, `installation_id`, `workflow_digest`, `profile`, `source_commit`, `last_request_id`, `last_request_action`, `terminal`, `terminal_reason` (nullable), `resources_absent`, `cleanup_confirmed`, `revocation_reason` (nullable), `revoked_at` (nullable Unix `i64`).
- **Independent observation guarantees**:
  - `job_uid` and `pod_uid` remain `null` until independently observed from Kubernetes (`GET .../jobs/{job_name}` and `GET .../pods?labelSelector=job-name={job_name}`).
  - Pods are accepted **only** when `metadata.namespace` matches AND `metadata.ownerReferences` contains a controller entry (`controller: true`, `apiVersion: "batch/v1"`, `kind: "Job"`, exact `job_name`, exact `job_uid`).
  - **Pod replacement detection**: observing >1 owned Pod or a `pod_uid` differing from the previously bound `pod_uid` immediately sets `pod_replacement_detected: true` and revokes admission (`accepted: false`, `revocation_reason: "pod_replacement_detected"`).

### 8. `GET /api/v1/installations/{installation_id}/missions/{mission_id}/admission`

- **Required roles**: `read` or `mission_operator`.
- **Closed response (`MissionAdmissionViewV1`, `schema_version: "ai-guard.mission-admission.v1"`)**:
  - `schema_version`: `"ai-guard.mission-admission.v1"`
  - `operation_id`, `admission_id`, `accepted`, `state`, `generation`, `policy_generation`, `cluster_id`, `namespace`, `job_name`, `job_uid`, `pod_name`, `pod_uid`, `pod_replacement_detected`
  - `mission`: complete `MissionAssignmentV1` object
  - `identity`: verified `WorkloadIdentityV1` (`issuer`, `subject`, `tenant_id`, `installation_id`, `instance_id = observed pod_uid`), or `null` before Pod observation
  - `observed_at` (Unix `i64`), `revocation_reason` (nullable), `revoked_at` (nullable Unix `i64`)
- The gateway re-checks mission expiry after Kubernetes reconciliation and returns the closed `ai-guard.mission-admission.v1` schema expected by `GuardClient.observe_admission` in OVPT AIFM C12.

### 9. `POST /api/v1/installations/{installation_id}/mission-operations/{operation_id}/cancel`

- **Required role**: `mission_operator`.
- **Closed request (`ai-guard.mission-cancel-request.v1` / `MissionMutationRequestV1`)**:
  - `schema_version`: `"ai-guard.mission-cancel-request.v1"`
  - `request_id`: canonical non-nil UUID distinct from `operation_id`
  - `expected_generation`: positive integer (`>= 1`)
  - `job_uid`: optional canonical UUID (`string | null`)
  - `pod_uid`: optional canonical UUID (`string | null`)
  - `reason`: optional, non-empty text of up to 256 UTF-8 bytes, without control characters — **redacted via `Redactor` before SQLite/audit persistence**
- **Behavior & response**:
  - Persists cancellation intent and **immediately revokes admission** (`accepted: false`, `revocation_reason`, `revoked_at`) so C12 `observe_admission(mission_id)` rejects the worker immediately.
  - Issues UID-preconditioned Kubernetes Job deletion when `job_uid` is known.
  - Returns **`202 Accepted`** on fresh cancellation (`200 OK` on exact idempotent replay of the same `request_id`; `409 CONFLICT` on divergent payload or UID precondition conflict).
  - Keeps `cancel_requested` explicitly distinct from observed terminal state and **does not release quota**.
  - The acknowledgement carries `state: "accepted"` and `accepted: false`, including on replay. Use `GET /mission-operations/{operation_id}` for the same operation to confirm `cancelled` or `removed`. If the state is still pending, report the cancellation as unconfirmed.

### 10. `POST /api/v1/installations/{installation_id}/mission-operations/{operation_id}/remove`

- **Required role**: `mission_operator`.
- **Closed request (`ai-guard.mission-remove-request.v1` / `MissionMutationRequestV1`)**:
  - `schema_version`: `"ai-guard.mission-remove-request.v1"`
  - `request_id`: canonical non-nil UUID distinct from `operation_id`
  - `expected_generation`: positive integer (`>= 1`)
  - `job_uid`: optional canonical UUID (`string | null`)
  - `pod_uid`: optional canonical UUID (`string | null`)
  - `reason`: optional, non-empty text of up to 256 UTF-8 bytes, without control characters — **redacted via `Redactor` before SQLite/audit persistence**
- **Safe deletion & reconciliation guarantees**:
  1. If `job_uid` is still unknown (lost CREATE response), queries Kubernetes `GET .../jobs/{job_name}` first. **If that Kubernetes `GET` fails while `job_uid` is unknown, the handler propagates `503 SERVICE_UNAVAILABLE` (`retryable: true`)** — it never assumes the Job is absent.
  2. Calls `DELETE /apis/batch/v1/namespaces/{ns}/jobs/{job_name}` with `DeleteOptions` `{ "apiVersion": "meta.k8s.io/v1", "kind": "DeleteOptions", "preconditions": { "uid": "<job_uid>" }, "propagationPolicy": "Background" }`.
  3. If a **foreign-UID Job** was recreated under the same name, Kubernetes rejects the UID precondition (`409`/`412`), ai-guard preserves that foreign Job untouched, records an audited conflict, returns `409 CONFLICT`, and subsequent reconciliation inspects strictly by original `job_uid` so the foreign Job is never confused with the original mission.
  4. Returns **`202 Accepted`** on fresh removal request (`200 OK` on exact replay).
  5. Quota is released (`quota_held = false`, `cleanup_confirmed = true`, `state = "removed"`) **only** once subsequent observation (`GET /mission-operations/{operation_id}`) confirms both the exact `job_uid` and all of its controller-owned Pods are absent.

### Exact Error Envelope, HTTP Statuses, and `retryable` Semantics

All Mode 2 application error responses return the closed JSON envelope `ai-guard.aifm-error.v1` with `code` in `UPPER_SNAKE_CASE`, a closed redacted static diagnostic `message` (never leaking secrets, host paths, stack traces, or raw Kubernetes bodies), explicit boolean `retryable`, and UUID `correlation_id`:

```json
{
  "schema_version": "ai-guard.aifm-error.v1",
  "code": "SANDBOX_NOT_QUALIFIED",
  "message": "gVisor RuntimeClass or j05 deny-all NetworkPolicy is not qualified",
  "retryable": false,
  "correlation_id": "99999999-9999-4999-8999-999999999999"
}
```

| HTTP status | Closed `code` | `retryable` | Meaning |
|---|---|---|---|
| `400` | `INVALID_REQUEST` | `false` | Unexpected query string, non-JSON `Content-Type`, malformed/duplicate-key/over-deep JSON, unknown field, invalid UUID/revision/Base64/SHA-256, unknown profile, or invalid policy syntax |
| `401` | `UNAUTHORIZED` | `false` | Missing, malformed, unknown, or duplicate `Authorization: Bearer` header (checked before path/body parsing; rate-capped audit) |
| `403` | `FORBIDDEN` | `false` | Cross-tenant or wrong `{installation_id}` scope, insufficient machine role, `administrator_id != principal_id`, expired mission (`expires_at <= now`), unapproved image digest, or policy privilege ceiling violation (rate-capped audit) |
| `404` | `NOT_FOUND` | `false` | **Mode 1 Standalone**: uniform opaque `404` across all HTTP methods with **no `Allow` header**. **Mode 2**: revision, activation, operation, or mission not found within the authenticated installation |
| `408` | `REQUEST_TIMEOUT` (transport/body timeout) | `true` | Slow request body upload exceeded the bounded body-read timeout |
| `409` | `CONFLICT` | `false` | Same policy `revision` with different content, divergent payload for existing `operation_id`/`request_id`, CAS `expected_generation` mismatch, active policy generation/digest drift on submit, or Kubernetes `preconditions.uid` conflict |
| `413` | `PAYLOAD_TOO_LARGE` (oversized `Content-Length` / body) | `false` | Request exceeds `64 KiB` on control endpoints or `2 MiB` on `PUT /policy-revisions/{revision}` |
| `429` | `QUOTA_EXCEEDED` | `true` | Active mission quota (`max_active_missions`) reached |
| `429` | `TOO_MANY_REQUESTS` | `true` | This credential has reached its limit of concurrent requests |
| `503` | `SANDBOX_NOT_QUALIFIED` | `false` | Missing, mismatched, non-allowlisted, or deleting kernel-isolation `RuntimeClass` (`node.k8s.io/v1`), missing/wildcard `NetworkPolicy` for `j05`/`worker-v2*`, or missing `worker_mtls_secret_name` / forbidden K8s API audience for `worker-v2*` (**0 Job created**) |
| `503` | `POLICY_DIVERGENT` | `true` | Active policy is stale (`fresh: false`) or diverges from companion SQLite store / watched file (`replica_divergent: true`) |
| `503` | `SERVICE_UNAVAILABLE` | `true` | Transient Kubernetes API transport/busy/timeout failure, companion SQLite store unavailable, or Kubernetes `GET` failure while `job_uid` is unknown during `remove` |

## Privilege Ceiling Scope vs Kubernetes Job Builder Enforcement

Two separate, non-substitutable enforcement layers protect Mode 2 executions. Neither replaces the other:

| Enforcement layer | What it actually enforces | Cannot be bypassed by |
|---|---|---|
| **AIFM Policy Revision Ceiling** (`Policy::parse_strict_aifm`, `src/policy.rs`) | Validates closed JSON schema (`allowed_argv`, `denied_executables`, `deny_unknown_fields`, no duplicate keys, `<= 256 KiB`, `<= 256` entries); enforces mandatory floor of `denied_executables` (`sh`, `bash`, `sudo`, `su`, `rm`, `dd`, `mkfs`, `curl`, `wget`, `docker`, `podman`, `nsenter`, `unshare`, `mount`, `umount`); blocks all shells, wrappers, interpreters (including versioned prefixes), network/container tools, and privilege-escalation binaries across `allowed_executables` (`argv[0]`) **and across the full `argv`**; rejects wildcards, relative/unapproved executable paths, `..` traversal, NUL, and control characters | `PUT /policy-revisions/{revision}` or tampered `active_policy_json` in SQLite (re-checked at startup) |
| **Kubernetes Job Builder & Preflight** (`KubernetesJobBackend` / `JobLaunchSpec`, `src/runtime/kubernetes/job.rs`) | Verifies `node.k8s.io/v1` gVisor `RuntimeClass` (name, expected handler, not deleting) and verified deny-all `NetworkPolicy` preflight for `j05`; pins images strictly to `kubernetes.allowed_images` immutable `@sha256:...` digests; sets `automountServiceAccountToken: false`, `enableServiceLinks: false`, `hostNetwork/hostPID/hostIPC/shareProcessNamespace: false`, `runAsNonRoot: true`, UID/GID `1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, bounded `emptyDir` mounts, `parallelism: 1`, `completions: 1`, `backoffLimit: 0`, `restartPolicy: Never`, profile `activeDeadlineSeconds`, and strict projected-token isolation | Any `PolicyAdmin` revision (the policy DTO has no fields that can alter gVisor, NetworkPolicy, image allowlist, ServiceAccount automount, or Pod security context) |

## Canonical Resource & Security Profiles (`AIFM-023` + `worker-missions.v2`)

Mode 2 accepts **only** the following **6 canonical profile names** on `POST /mission-operations` (any other string or undocumented alias is rejected with `400 INVALID_REQUEST`). The 3 `AIFM-023` profiles (`j05`, `readiness-probe`, `bootstrap-abc-v1`) remain strictly unchanged; the 3 `worker-v2*` profiles support `worker-missions.v2`:

| Canonical profile | Security context | CPU / RAM / Ephemeral storage / Deadline | Projected ServiceAccount token & mTLS mount | Network & `RuntimeClass` preflight | Container env vars |
|---|---|---|---|---|---|
| `j05` | Isolated business code (`AIFM-023`) | `2 CPU` / `4096 MiB` / `10240 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `300 s` | **Zero projected token**, **zero mTLS Secret**, **zero `bootstrap` `initContainer`** (hardened `worker` container only) | **Mandatory gVisor `RuntimeClass`** + **mandatory verified deny-all `NetworkPolicy`** in namespace (`503 SANDBOX_NOT_QUALIFIED`, `retryable: false`, 0 Job created if absent/mismatched) | Strictly non-secret correlation vars: `AIGUARD_MISSION_ID`, `AIGUARD_ATTEMPT_ID`, `AIGUARD_OPERATION_ID`, `AIGUARD_EXECUTION_MODE` |
| `readiness-probe` | Bounded readiness probe (`AIFM-023`) | `2 CPU` / `1024 MiB` (`1 GiB`) / `1024 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `120 s` (`256 PID` target) | **Zero projected token**, **zero mTLS Secret**, **zero `bootstrap` `initContainer`** | Default deny; optional `RuntimeClass` if configured | No secrets, no projected token |
| `bootstrap-abc-v1` | AIFM C12 + Unleash bootstrap (`AIFM-023`) | `2 CPU` / `2048 MiB` / `2048 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `300 s` | Projects short-lived ServiceAccount token (`identite-aifm`, mounted read-only at `/run/aifm/identity/token`, mode `0400`, audience `projected_token_audience`, TTL `600..=3600 s`) **only into the `bootstrap` `initContainer`** — NEVER into `worker`; **zero mTLS Secret** | Egress restricted by cluster NetworkPolicy to private AIFM C12 origin (explicit private CA); optional `RuntimeClass` if configured | No ai-guard control or Kubernetes API credentials |
| `worker-v2` | `worker-missions.v2` (`workflow_run`, `automation_replay`, `commit_review` v2) | `2 CPU` / `2048 MiB` / `4096 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `600 s` | Short-lived projected token (`identite-aifm`, `/run/aifm/identity/token`, mode `0400`, auto-rotated, non-K8s-API AIFM audience) + closed mTLS Secret (`identite-mtls-worker`, `/run/aifm/mtls/{tls.crt,tls.key,ca.crt}` only, mode `0400`, `optional: false`) mounted **read-only in main `worker` container**; zero `bootstrap` `initContainer` | **Mandatory `gVisor` or `Kata` `RuntimeClass`** (`runsc`/`gvisor`/`kata`/`kata-*`; `runc` refused) + **mandatory default-deny or closed C12 `NetworkPolicy`** (wildcard egress and public `ipBlock` refused) + `worker_mtls_secret_name` and `egress_policy.c12_control_endpoint` required (`503 SANDBOX_NOT_QUALIFIED`, 0 Job) | Explicit `args: ["worker","mission"]` (image `ENTRYPOINT` preserved); non-secret correlation + `AIGUARD_INSTALLATION_ID`, `AIGUARD_IMAGE_DIGEST`, `AIGUARD_ACTIVE_DEADLINE_SECONDS`, `AIGUARD_C12_BASE_URL`, `AIGUARD_POLICY_DIGEST`, `AIGUARD_BEARER_TOKEN_PATH`, `AIGUARD_WORKER_MTLS_{CERT,KEY,CA}_PATH`, `AIGUARD_WORKER_EGRESS_MODE=c12-only` (+ resume vars on Pod 2); **zero LLM/OAuth secrets** |
| `worker-v2-j05` | `worker-missions.v2` isolated code diagnostic (`code_diagnostic_j05`) | `2 CPU` / `4096 MiB` / `10240 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `300 s` | Same read-only projected token + closed mTLS Secret mount in main `worker` container as `worker-v2` | Same mandatory `gVisor`/`Kata` `RuntimeClass` + default-deny/closed C12 `NetworkPolicy` + `worker_mtls_secret_name` + `egress_policy.c12_control_endpoint` preflight as `worker-v2` | Same explicit `args` and non-secret vars as `worker-v2` (`AIGUARD_WORKER_EGRESS_MODE=c12-only`); **zero LLM/OAuth secrets** |
| `worker-v2-web` | `worker-missions.v2` web research (`web_research` / `unleash-browser`) | `2 CPU` / `4096 MiB` / `4096 MiB` (`256 MiB` `/tmp`, `64 MiB` `/home/agent`) / `600 s` | Same read-only projected token + closed mTLS Secret mount in main `worker` container as `worker-v2`, PLUS dedicated projected token (`web-egress-token`, `/run/aifm/web-egress/token`, audience `ai-guard-web-egress`) for the off-pod CONNECT mediator | **Mediated off-pod** via `agentsandbox web-egress-mediator` (`POST /egress/mediated-connect`, pinned-IP dial, live revocation latency ≤ 30 s, ADR 0001 / OPUS-031); **refused fail-closed** (`503 SANDBOX_NOT_QUALIFIED`, `reason: "web_egress_mediator_unavailable"`, 0 Job) if `egress_policy.web_egress_mediator` is unconfigured; public `ipBlock` egress policies on workers are always refused | Same explicit `args` and non-secret vars as `worker-v2` (`AIGUARD_WORKER_EGRESS_MODE=c12-and-web-permits`) PLUS `HTTPS_PROXY`/`HTTP_PROXY` pointing to the mediator and `NO_PROXY` for C12; **zero LLM/OAuth secrets** |

## Exact `AifmConfigV1` Configuration Schema (`--aifm-config`)

Mode 2 is enabled exclusively by passing `--aifm-config <path>`, pointing to a **private `0600` regular file** (`<= 256 KiB`, outside Git, outside workspaces, outside worker containers). Every object uses `#[serde(deny_unknown_fields)]`, rejects duplicate JSON keys at any depth, and limits nesting depth to `32`. See the public executable example in [docs/examples/aifm-config.example.json](examples/aifm-config.example.json).

### Top-Level `AifmConfigV1` Keys

| Key | Type & bounds | Description |
|---|---|---|
| `schema_version` | string (exact) | Must equal `"ai-guard.aifm-config.v1"` |
| `tenant_id` | canonical non-nil UUID | Primary tenant served by this Mode 2 gateway instance (anchored in `aifm_meta.tenant_id`; default target when a request omits `tenant_id`) |
| `allowed_tenant_ids` | optional UUID array (`0..=64`, default `[]`) | Optional allowlist of additional canonical non-nil tenant UUIDs served by this installation (rejects `Uuid::nil()`, duplicates, and `> 64` entries; primary `tenant_id` may appear once). Each resource, quota, volume, revocation, UI proxy session, and audit row is strictly isolated under its effective tenant; the primary-tenant machine credential may select a secondary allowed tenant via the body `tenant_id` or optional `x-aiguard-tenant-id` header, while secondary-tenant credentials remain strictly pinned to their own `tenant_id` and cannot mutate installation-wide policy or `suspend-for-approval` (`ASTRA-009/010` freeze). |
| `installation_id` | canonical non-nil UUID | Single installation served by this Mode 2 gateway instance |
| `state_dir` | path | Private `0700` directory holding the companion store `aifm_control.sqlite` (`0600`) |
| `checkpoint_budget_bytes` | optional integer `>= 67108864` (default `268435456`) | Cap on persistent workspace checkpoint archives in `state_dir`; each capture in flight counts as 64 MiB. A checkpoint that would exceed it returns `503` before capture. Keep it below the state volume size: under an `emptyDir`, `statvfs` reports the node disk, not `sizeLimit` (CLD-094). |
| `max_active_missions` | integer `1..=1000` | Concurrent active mission quota enforced atomically before Kubernetes CREATE |
| `policy_freshness_window_seconds` | integer `1..=300` (default `30`) | Maximum age of `observed_at` before `fresh` becomes `false` and launches block |
| `watched_policy_file` | optional path | Optional watched policy file for disk-drift checks (defaults to gateway `--policy` when omitted) |
| `credentials` | array (`1..=256`) | Scoped machine credentials (`AifmMachineCredentialConfig`) |
| `kubernetes` | object | Closed Kubernetes authority, TLS trust, credentials, workload identity, gVisor, and image allowlist (`AifmKubernetesConfigV1`) |

### `credentials[]` (`AifmMachineCredentialConfig`)

| Key | Type & bounds | Description |
|---|---|---|
| `credential_id` | string (`1..=128`, `[A-Za-z0-9._-]`, unique) | Stable audit identifier for the credential |
| `principal_id` | canonical non-nil UUID | Machine principal UUID (for `policy_admin`, must equal `administrator_id` in policy mutation requests) |
| `tenant_id` | canonical non-nil UUID | **Must belong to `{tenant_id} ∪ allowed_tenant_ids`** (refused at startup on mismatch) |
| `installation_id` | canonical non-nil UUID | **Must equal top-level `installation_id`** (refused at startup on mismatch) |
| `role` | `"read"` \| `"policy_admin"` \| `"mission_operator"` | Closed machine RBAC role |
| `token_file` | path (private `0600` regular file) | Strictly file-backed bearer secret (`16..=4096` printable ASCII bytes, distinct across entries). **Inline `token` is never accepted in configuration files.** |
| `mtls_allowed_identities` | optional string array (default `[]`) | Allowed mTLS client certificate identities for this credential (typed prefixes `spiffe://`/`uri:`, `dns:`, `cn:`, `sha256:`). When non-empty, any request lacking a matching `PeerClientCert` is refused (`403 FORBIDDEN`). |

### `kubernetes` (`AifmKubernetesConfigV1`) & `kubernetes.authority` (`KubernetesAuthorityV1`)

| Key | Type & bounds | Description |
|---|---|---|
| `cluster_id` | string (`1..=128`, no control chars) | Operator-assigned logical cluster identifier echoed in observations |
| `authority.version` | integer (exact `1`) | Schema version of `KubernetesAuthorityV1` |
| `authority.authority_id` | canonical non-nil UUID | Immutable control authority identifier |
| `authority.endpoint` | HTTPS URL (`<= 2048`, path `"/"`, no query/fragment/userinfo) | Explicit private Kubernetes API origin (redirects and env proxies disabled; zero `kubeconfig` discovery) |
| `authority.cluster_namespace_uid` | canonical non-nil UUID | Provisioned `kube-system` namespace UID anchoring cluster identity |
| `authority.namespace` | RFC-1123 DNS label (`<= 63`) | Dedicated mission namespace (forbids `default`, `kube-system`, `kube-public`, `kube-node-lease`) |
| `authority.namespace_uid` | canonical non-nil UUID (`!= cluster_namespace_uid`) | Provisioned target namespace UID |
| `authority.trust_sha256` | 64 lowercase hex chars (no `sha256:` prefix) | SHA-256 digest of the pinned private CA file (`ca_file`) |
| `ca_file` | path (private `0600`, `<= 64 KiB`) | Explicit private PEM CA bundle verifying the Kubernetes API server |
| `bearer_token_file` | optional path (private `0600`, `<= 8 KiB`) | Mutually exclusive with `client_cert_file` + `client_key_file`: static bearer token authenticating to the Kubernetes API |
| `client_cert_file` / `client_key_file` | optional paths (private `0600`, `<= 64 KiB` / `<= 16 KiB`) | Mutually exclusive with `bearer_token_file`: mTLS client certificate and private key for the Kubernetes API |
| `worker_service_account` | RFC-1123 DNS label (`1..=63`) | Kubernetes `ServiceAccount` name assigned to mission Pods (`automountServiceAccountToken: false`) |
| `workload_issuer` | string (`1..=512`) | Expected OIDC/ServiceAccount token issuer recorded in `WorkloadIdentityV1` |
| `projected_token_audience` | string (`1..=128`, printable ASCII) | Dedicated AIFM audience for `bootstrap-abc-v1` and `worker-v2*` projected tokens (never the Kubernetes API audience; rejected fail-closed on `worker-v2*`) |
| `projected_token_expiration_seconds` | integer `600..=3600` (default `600`) | Short-lived projected token TTL for `bootstrap-abc-v1` and `worker-v2*` |
| `gvisor_runtime_class_name` | optional RFC-1123 DNS label | Configured `node.k8s.io/v1` `RuntimeClass` name (required for `j05` and `worker-v2*`, e.g. `"gvisor"` or `"kata-containers"`) |
| `gvisor_runtime_class_handler` | optional string (`1..=128`, printable ASCII) | Expected `RuntimeClass.handler` (required for `j05` and `worker-v2*`; `worker-v2*` accepts only allowlisted gVisor/Kata handlers `runsc`/`gvisor`/`kata`/`kata-*`) |
| `worker_mtls_secret_name` | optional RFC-1123 DNS subdomain (`1..=253`) | Kubernetes Secret carrying the closed worker mTLS key triple (`tls.crt`, `tls.key`, `ca.crt`) mounted read-only (`0400`, `optional: false`) at `/run/aifm/mtls` in `worker-v2*` Pods (**required for `worker-v2*`**, never mounted in `j05`, `readiness-probe`, or `bootstrap-abc-v1`) |
| `allowed_images` | array (`1..=64`) of `{ image_digest, image_ref }` | Immutable image allowlist where `image_digest` is `"sha256:<64 hex>"` and `image_ref` (`<= 256` chars) ends with `@<image_digest>` |

## Startup Integrity, `--policy` Restart Semantics, and Companion Audit

### `--policy` Seed Behavior on Mode 2 Restart (`11-017`)

When `aifm_control.sqlite` is initialized for the first time, the gateway's `--policy` seeds revision `1` / generation `1` with durable `active_policy_source = "file"` (when linked to a watched policy file) or `"bootstrap"`. On every subsequent Mode 2 restart against that existing companion store:

- **Durable source `"file"`**: if `--policy` (or `watched_policy_file`) on disk has changed relative to the durable `active_policy_sha256`, **startup refuses fail-closed** with an explicit diagnostic so silent policy drift across restarts cannot go unnoticed.
- **Durable source `"api"`**: once a `policy_admin` has activated a policy via `POST /policy-activations`, startup keeps the durable API revision authoritative and **explicitly announces that `--policy` is seed-only and superseded by the durable API revision** (never reverting the active AIFM policy back to the seed file, while human `owned_sources` launches continue using `--policy`).

### Companion Store Startup Integrity & Anti-Truncation Anchor (`11-007`, `11-008`)

On every Mode 2 startup reopening `aifm_control.sqlite`:
1. **Installation & tenant binding**: verifies `aifm_meta.{installation_id, tenant_id}` matches `--aifm-config` verbatim.
2. **Active policy integrity**: recomputes canonical SHA-256 of `aifm_meta.active_policy_json` against `active_policy_sha256`, cross-checks consistency with the corresponding row in `policy_revisions`, and re-validates the policy bytes through `Policy::parse_strict_aifm` — failing closed on any tampering or ceiling violation.
3. **Anti-truncation audit anchor**: replays the entire hash-chained append-only `aifm_audit_events` log from `seq = 1` (`prev_hash = GENESIS_HASH`), recomputing every SHA-256 link, and verifies that the final `(seq, hash)` equals the anchored `(audit_head_seq, audit_head_hash)` stored in `aifm_meta` — refusing startup fail-closed if audit rows were silently truncated, deleted, or rewritten.
4. **Rate-capped `401`/`403` refusal auditing**: authentication and authorization refusals are durably appended to `aifm_audit_events` (scrubbed by `Redactor`) under a bounded rate cap.
5. **Retention**: the gateway never deletes `aifm_audit_events` rows; the log lasts as long as `aifm_control.sqlite` and is outside the Store audit retention. UI tickets and sessions are purged one hour after expiry, at the next ticket issuance (see [`PERSISTENT_WORKSPACES_V1.md`](engineering/PERSISTENT_WORKSPACES_V1.md)).

## AIFM C12 and Unleash Interoperability Sequence

Pinned interoperability references for this batch:
- **AIFM C12**: revision `ab422e31` — existing internal routes `POST /internal/v1/worker-missions/fetch`, `POST /internal/v1/worker-missions/acknowledge`, `POST /internal/v1/worker-missions/acknowledgement`, plus planned `claim-start` contract distinguishing `emit_once` and `already_consumed`.
- **Unleash**: revision `c6ce57da` — daemon readbacks `Hello`, `GetWorkflowValidation`, `PublishWorkflowVersion`, `GetWorkflowVersion`.

```mermaid
sequenceDiagram
    participant Op as "AIFM Control (policy_admin / mission_operator)"
    participant AG as "ai-guard Gateway Mode 2"
    participant K8s as "Kubernetes API (batch/v1, core/v1, node.k8s.io/v1)"
    participant Pod as "Worker Pod (bootstrap-abc-v1 / j05)"
    participant C12 as "AIFM C12 (ab422e31)"
    participant Unl as "Unleash Daemon (c6ce57da)"

    Op->>AG: "PUT /policy-revisions/{rev} + POST /policy-activations (expected_generation>=1)"
    Op->>AG: "GET /policy-observation (fresh=true, replica_divergent=false)"
    Op->>AG: "POST /mission-operations (ai-guard.mission-operation-request.v1)"
    AG->>AG: "Check auth, scope, policy, image, quota, gVisor/NetworkPolicy + persist pre-CREATE"
    AG->>K8s: "POST batch/v1 Jobs (backoffLimit=0, automountServiceAccountToken=false)"
    AG->>K8s: "Observe Job UID and ownerReferences-verified Pod UID independently"
    Op->>AG: "GET /mission-operations/{op_id} (job_uid, pod_uid)"
    Pod->>C12: "POST /internal/v1/worker-missions/fetch (bootstrap-abc-v1 projected token)"
    C12->>AG: "GET /missions/{mission_id}/admission (observe_admission)"
    AG-->>C12: "ai-guard.mission-admission.v1 (accepted=true, identity.instance_id=pod_uid)"
    Pod->>C12: "claim-start (planned) -> emit_once | already_consumed"
    Note over Pod,Unl: "Zero business task before emit_once confirmation"
    Pod->>Unl: "Hello / GetWorkflowValidation / PublishWorkflowVersion / GetWorkflowVersion"
    Pod->>C12: "POST /internal/v1/worker-missions/acknowledge & acknowledgement"
    Op->>AG: "POST /cancel (immediate revoke) then POST /remove (preconditions.uid)"
    AG->>K8s: "DELETE batch/v1 Jobs (preconditions.uid) + observe absence"
    AG->>AG: "Persist cleanup_confirmed=true and release quota"
```

### C12 and Unleash Coordination Invariants

1. C12 must read the admission endpoint documented in section 8 and verify `accepted == true`, `identity.instance_id == observed pod_uid`, `issuer`, `subject`, `tenant_id`, `installation_id` and `mission` before releasing the assignment to the worker.
2. **`emit_once` / `already_consumed` barrier**: zero business tasks start before receiving `emit_once` on the planned `claim-start` contract; replay after ACK loss receives `already_consumed` and forbids duplicate execution.
3. **AIFM vs Unleash (`c6ce57da`) version separation**: an AIFM release (e.g. `abc@7`) is distinct from a fresh Unleash daemon's initial local version (`1`). Publishing `abc@8` after assigning `abc@7` keeps `abc@7` fetch bytes immutable while rejecting regressive late re-submissions.
4. **Synthetic `j05` fixture**: nominal `j05` exercises `format_lot` (`LOT07 -> LOT-07`) inside a gVisor-isolated, `deny-all` network worker with zero projected token and zero bootstrap `initContainer`.

## Incident, Recovery, and Shutdown Rules

Workspace checkpoint archives use `ws-{workspace_id}-{unix_seconds}-{checkpoint_id}.tar.gz`. The ID matches the receipt, so two snapshots taken within the same second keep separate files. Only the five newest archives of each workspace are kept: older ones are deleted when a new checkpoint is recorded. All archives of the installation, plus 64 MiB per capture in flight, stay within `checkpoint_budget_bytes` (default 256 MiB): beyond it a checkpoint returns `503` and the existing archives are kept. A confirmed kill deletes every checkpoint archive of the workspace and its receipt, and clears `latest_checkpoint_sha256` and `latest_checkpoint_bytes`; the volume follows `remove_volume`.

An interrupted read resumes at the next unread byte. A receipt requires a complete copy within the 64 MiB limit and a successful exit from the capture command.

1. **Policy drift or staleness**: mismatched `expected_policy_generation`/`policy_digest` returns `409 CONFLICT`; stale or divergent policy (`fresh: false` or `replica_divergent: true`) returns `503 POLICY_DIVERGENT` (`retryable: true`) with 0 Job created. Re-read `GET /policy-observation` before retrying.
2. **Gateway Mode 2 restart**: reloads durable active policy from `aifm_control.sqlite` (enforcing startup SHA-256, `policy_revisions`, `parse_strict_aifm`, audit anchor, and `--policy` source semantics) and emits a fresh `instance_id`. In-flight missions remain readable and reconcilable.

The active count applies to the visible workspaces and includes sandboxes whose destruction is still in progress.

## Human Dashboard Ephemeral Sandboxes & Isolation Proofs

When Mode 2 (`--aifm-config`) is active, the authenticated human dashboard exposes two tenant-scoped endpoints (derived strictly from verified human auth + `X-AI-Guard-Context`):

- `GET /api/v1/human/ephemeral-sandboxes` (`ai-guard.ephemeral-sandboxes.v1`): requires an `Administration` context holding `ReadTenantMetadata` (OPUS-030), and lists up to the latest 100 tenant operations (`PROVISIONING`, `RUNNING`, `AWAITING_APPROVAL`, `RESUMING`, `DESTROYING`, `DESTROYED`) with remaining lifetime and cleanup observations. Badges describe the profile declared by the service. Default-deny egress, C14 relay, system restrictions and `RuntimeClass` require separate verification on the pod. Filters and counts cover these rows. `residual_pods_total` counts operations awaiting proof of resource absence. An exact pod count requires a separate inventory.
- `POST /api/v1/human/ephemeral-sandboxes/{operation_id}/kill` requires an `Administration` context holding `StopSession` (a mission carries no human owner), with PNC-G4 context revalidation. A stop request can still return `DESTROYING`. `DESTROYED` requires `resources_absent`, `cleanup_confirmed` and zero residual pods. A terminal mission alone leaves cleanup unconfirmed.

If loading fails, the panel offers a retry and hides counts, details and controls until a successful read.

In standalone Mode 1 (without `--aifm-config`), `enabled` is `false` and the dashboard hides the ephemeral sandboxes panel cleanly.
3. **Uncertain `POST /mission-operations` (lost CREATE response)**: caller replays the identical payload with the **same `operation_id`** or polls `GET /mission-operations/{operation_id}`. The control plane inspects Kubernetes by deterministic `job_name` before taking any further action and never creates a duplicate Job.
4. **`Pending` or replaced Pod**: `pod_uid` stays `null` until observed. If a second `pod_uid` appears, admission immediately switches to `accepted: false` (`pod_replacement_detected: true`).
5. **Ordered shutdown (`cancel` then `remove`)**: call `POST /cancel` with a distinct `request_id` to revoke admission immediately (`202 Accepted`), then call `POST /remove` (`202 Accepted`) to issue UID-preconditioned deletion. If Kubernetes `GET` fails while `job_uid` is unknown, `remove` returns `503 SERVICE_UNAVAILABLE` rather than assuming absence. Quota is freed **only** after `GET /mission-operations/{operation_id}` observes absence of the exact `job_uid` and all controller-owned Pods.

## Qualification Boundary: Local Loopback Mocks vs Real Cluster (G11)

Per [AGENTS.md](../AGENTS.md), software tests with mocks and real-cluster qualification are strictly separated:

- **Level 1 — Local loopback mocked integration tests (`tests/aifm_023_integration.rs`)**:
  - The tests call the Axum router in process and exercise the Mode 2 SQLite store, live policy handle and Kubernetes client. `MockK8sServer` listens on loopback HTTPS. `MockC12Server` requires a client certificate on its HTTPS listener and calls the admission router in process. `MockUnleashDaemon` computes the workflow readback in memory. The Rust function `run_j05_format_lot_suite` produces the two J05 formatting results in the test process. [Integration test source](../tests/aifm_023_integration.rs)
  - The assertions cover disabled Mode 2 routes, machine permissions, policy activation and replay, error responses, schema checks, mission reservations and cleanup. The policy-decoupling test calls the fixture’s `/api/v1/decide` endpoint before and after a Mode 2 activation. The authenticated human launch through an owned gateway needs its own execution evidence.
  - **Does NOT prove**: live Linux kernel gVisor (`runsc`) confinement, real CNI `NetworkPolicy` packet enforcement, kubelet/apiserver ServiceAccount token projection, physical node CPU/RAM/OOM/PID/ephemeral-storage enforcement, or cross-machine network interoperability against real AIFM C12 and Unleash services.
- **Level 2 — Real Kubernetes + gVisor + live cross-machine qualification (required for G11)**:
  - Requires a live Kubernetes cluster with active gVisor `RuntimeClass`, real CNI enforcing `deny-all` on `j05` and restricted C12 egress on `bootstrap-abc-v1`, real AIFM C12 (`ab422e31` + `claim-start`) and Unleash (`c6ce57da`) services, private CA chains, and digest-pinned images.
  - **Current status: `NOT_RUN` — Gate G11 remains explicitly `BLOCKED`** in [PRODUCTION_READINESS.md](engineering/PRODUCTION_READINESS.md). See the full acceptance matrix in [TEST_STRATEGY.md](engineering/TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation).
