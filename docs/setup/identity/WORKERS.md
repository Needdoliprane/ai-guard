# Named human worker registry reads

This administrative view reads the existing tenant worker/broker registry. It requires a local named identity or an admitted OIDC access token, an offered **administration** context and explicit `read_worker_registry`. It covers that authenticated tenant's infrastructure metadata; `read_metadata`, `read_tenant_metadata`, `read_broker_registry`, realm administration and account names confer no implicit access. A human session receives no runner/viewer/broker credential.

## Native V1 storage prerequisites

Native V1 installations created with `agentsandbox human-sources initialize-native`, `agentsandbox up --initialize-new`, or `agentsandbox setup prepare` initialize SQLite Store15 directly with named worker-registry read support enabled from creation. Legacy `agentsandbox migrate-control` and pre-V1 schemas 1–14 (including the historical 5→6→7→8→9→10 step migrations) were retired and removed in V1; do not attempt to upgrade an older schema in place. Keep legacy stores archived read-only and start from a fresh native V1 installation.

## Grant only the approved tenant access

The initial operator created by `initialize-native` or `up --initialize-new` receives administrative capabilities according to the native setup contract; additional local readers or OIDC memberships must explicitly include `read_worker_registry` in their active control-side membership. Only trusted control/offline authority may introduce or reactivate this tenant-wide right; an organization membership administrator may retain or remove it via the dashboard membership editor (`manage_memberships`), never add or reactivate it.

OIDC also requires the explicit verified-access-token claim ceiling. This is a **single rule fragment** inside the existing reviewed `gateway.mapping.rules`, not a complete configuration or a role creation command:

```json
{
  "claim_path": ["resource_access", "ai-guard-api", "roles"],
  "equals": "guard-worker-reader",
  "capabilities": ["read_worker_registry"]
}
```

Use the actual approved client/claim/role; update a matching existing rule instead of duplicating it. Increment `gateway.mapping.revision` and restart with the same data/configuration. Never put an administrative capability in `default_capabilities`. Both active membership and ceiling are necessary; a role alone grants nothing and cannot select another tenant. No distributed discovery/default manifest automatically grants this right.

Reauthenticate, choose the offered administration context, then open **Workers**. A worker-only context opens that view without resource, event, broker, export or SSE calls. Withdraw the right through an audited membership revision or an updated ceiling/new login. Context/identity refusal purges page, cursor and detail; late responses cannot restore them. Revocation cannot retract already received bytes.

## Read scope, failures and remaining obligations

`GET /api/v1/human/workers` accepts `limit` (default 25, 1–100), an opaque `cursor`, and optional server-side search `q=` (1–64 NFC characters, bounded to 256 scanned positions per page). The closed response is bounded to 256 KiB; traversal is bounded to 1000 pages / 16 MiB within the context lifetime (at most 300 s). It uses one checked authorization/projection/read-audit transaction per page, then reauthentication before publication. Empty pages share the durable human F1 tenant/principal budgets. A receipt proves recording of the read, not delivery or runtime execution. Cursors are specific to Workers, identity, context, authorization version, query and limit.

The whitelist contains identifiers/revision, control state/quota, declared session reference, selected runtime/resource limits and last observed runtime metadata. It excludes commands, argv/env/content, credential references/names, host/volume/container paths/names and arbitrary errors. Broker associations are historical ownership of an authority label and may postdate a worker fact; they do not prove which physical broker/incarnation launched or inspected it. Unknown runtime inventory/usage stays unknown; no page-derived tenant total or bill is presented.

Loading, empty, error, forbidden and stale reads remain distinct. A later transport/storage error keeps the permitted last page dated/stale; an identity/context/permission refusal removes it and open details. Visible-page polling is at most every30seconds, without an end-to-end notification deadline. No implicit worker SSE channel is granted. On `429 audit_read_budget_exhausted`/`contact_operator`, automatic reads stop: preserve audit/policy/receipts, repair capacity, then use the explicit operator-intervention retry. A503 is never an empty registry or viewer fallback.

**The personal worker view remains an obligatory open gap.** A declared `launch.session_id` cannot establish human ownership. The authenticated initiator/request/delegation/admission chain must be implemented and qualified before that view can be claimed complete. This administration slice does not qualify remote broker transport, the complete unified cloud/personal journey, real runtime confinement, capacity100 or a production release. Software fixtures are not real deployment qualification.

### Historical identifiers, dates and exact exit codes

The four human worker identifiers (`worker_id`, `request_id`, `attempt_id`, `session_id`) retain the control contract's canonical UUID format, including nil; the Workers keyset cursor accepts that same position. Broker, read-receipt and credential identities keep their own validation contracts.

Runtime date fields have separate `known|absent|unknown` states: `observed_started_at_status`, and `observed_at_status`, `started_at_status`, `finished_at_status` inside `last_observation`. `known` means an interpretable supplied value, not coherent chronology, actual completion or independent observation coverage. Known values are canonical UTC with nanoseconds preserved; absent values are null/`absent`, and uninterpretable runtime starts are null/`unknown` without the raw invalid text. The historical start classifier treats nonpositive starts as unknown. `observed_at` has no added positive-epoch restriction; a valid RFC3339 finish at epoch0 remains known. A known UTC rendering must fit the published four-digit RFC3339 year domain and roundtrip the same instant and nanoseconds. A valid required source whose UTC rendering crosses that domain becomes null/`unknown`; malformed raw `observed_at` remains a storage error, and `absent` is never permitted for this mandatory source. Contradictory chronology retains the control's InDoubt/quota state, with duration unknown. The UI computes no duration from these timestamps.

The human `exit_code` is null or a canonical signed decimal **string** within i64 bounds (`-9223372036854775808` to `9223372036854775807`). The frontend validates with BigInt and displays it exactly; it never converts it to Number. Original technical WorkerV1/Observe records and their integer/date contracts remain unchanged.

## Compose worker and broker pages

> **Retired in V1:** The composite route `GET /api/v1/human/federation/workers` and the legacy **Fédération** tab were retired in native V1 (`route_gate` returns `503 identity_unavailable`, the dashboard proxy blocks the route, and the frontend parser removed it in lot D-6). In V1, read `GET /api/v1/human/workers` and `GET /api/v1/human/owned/brokers` separately, or open the unified **Supervision** view ([supervision guide](../supervision/README.md)), which composes authorized registries client-side according to the server-issued `operations` catalogue.

The [dated software and fixture-browser evidence](../../engineering/evidence/2026-11-07/federated-worker-ui/README.md) remains preserved as historical reference only. Physical multi-broker remote transport and multi-host federation remain outside V1 scope.
