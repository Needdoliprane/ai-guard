# Workload identities, broker registry and directed relay

[Français](README.fr.md) · [Setup index](../README.md) · [Local broker](../broker/README.md) · [Named access](../identity/README.md) · [SSO](../sso/README.md)

This guide describes the Rust gateway's technical HTTP contracts for workload credentials, broker declarations and directed worker messages. They use one existing SQLite database per tenant. These endpoints do not start workers. An explicitly configured trusted broker can [publish its own presence](../broker/PRESENCE.md); this does not supply remote job control or complete federation. Workers retain `network: "none"`; the private Unix/runtime transport that would connect them to this relay is not wired or qualified. Do not attach a worker to the control network to make these examples reachable.

Use the [engineering ledger](../../engineering/CURRENT_STATE.md), [validation](../../engineering/VALIDATION.md) and [gates](../../engineering/PRODUCTION_READINESS.md) for qualification. HTTP backend behavior alone does not establish the A1/A2/B1 three-worker recipe, federation, multiple hosts, complete human administration or measured capacity for 100 workers.

## Prepare storage without activating execution

> [!NOTE]
> **Historical (removed in V1):** `agentsandbox migrate-control` and sequential legacy SQLite schema migrations (2→7) were removed in native V1. New installations initialize a fresh Store15/Store16 owned source with `agentsandbox human-sources initialize-native` (see [Identity](../identity/README.md)) and enroll brokers with `agentsandbox human-sources broker-identity enroll` (see [Owned federation control](../federation-control/README.md)). Keep any pre-V1 format 2–14 database archived read-only rather than attempting an in-place migration or editing `user_version`.

## Enable named broker registry reads

> [!NOTE]
> **Historical (removed in V1):** `agentsandbox migrate-control` (schema 6→7) and `GET /api/v1/human/brokers` were removed/closed in native V1. Store15/Store16 owned sources initialized via `agentsandbox human-sources initialize-native`, `agentsandbox up --initialize-new`, or `agentsandbox setup prepare` already include the owned human broker view (`GET /api/v1/human/owned/brokers`, Administration context + explicit `read_broker_registry`; see [Identity](../identity/README.md#authorize-named-broker-registry-readers), [SSO](../sso/README.md#opt-in-to-broker-registry-reads), and [Owned federation control](../federation-control/README.md)).

## Set a bounded workload audit policy

[workload-audit.json](examples/workload-audit.json) is a public, secret-free V1 example for `--max-events 100000` with the default control/identity reserves. In native V1 (`--tenants-file`), place the JSON object in the relevant tenant entry's optional `workload_audit_policy` field (the legacy single-tenant `--workload-audit-file` gateway CLI flag was removed in V1). Keep the tenant's existing `data`, quota and optional `audit_capacity_policy` consistent across consumers; neither a public example nor a request body selects the tenant.

| Budget in the supplied example | Events | Prepared audit payload bytes |
|---|---:|---:|
| All workload audit in the tenant | 25000 | 67108864 (64 MiB) |
| All worker principals together | 18750 | 50331648 (48 MiB) |
| One broker or worker principal | 6250 | 16777216 (16 MiB) |
| Existing default control reserve | 25000 | 67108864 (64 MiB) |
| Existing default identity reserve | 12500 | 33554432 (32 MiB) |

Both dimensions apply. A principal budget must be positive and strictly smaller than the tenant budget. Worker principals together are admitted up to the tenant budget minus one principal budget, so broker heartbeats and checkpoints keep at least one principal share. The tenant workload budget must fit within physical capacity after the existing control and identity reserves. Physical prepared payload capacity is 256 MiB; `--max-events` bounds events. These are shared occupancy checks, not independent storage partitions: existing ordinary and human-read events consume space too. The example does not prove free capacity or guarantee an operation can be recorded.

Workload usage is cumulative and durable, keyed by broker ID or worker ID within its tenant. Heartbeats, sends, ACKs and inbox read receipts consume their applicable workload budget; an empty inbox page discloses nothing and records no receipt. Re-reading messages already disclosed to the same worker identity writes no new receipt; a gateway restart may audit a pending page once more. The automatic release of an expired relay body is an ordinary audit write charged to no workload budget: see the [retention limits](../relay/RETENTION.md#limits). Rotation, a new credential, reconnect, restart or a policy change does not reset that principal's usage. Defaults derive from the existing reserves; insufficient automatic capacity disables new workload audit admission explicitly. Startup diagnostics report the resolved policy, source, fingerprint and admission-budget state, not a promise of remaining capacity.

On `429 audit_workload_budget_exhausted` with `retry_action:"contact_operator"`, preserve database, policy and receipts, and inspect occupancy. Repeated timer retries or rotation cannot recover this cumulative budget. A deliberate policy increase helps only within physical capacity and protected reserves. No automatic archival, purge or qualified archive procedure is supplied. Do not delete audit events to free capacity. Physical exhaustion or unavailable mandatory storage remains an error.

## Configure Kubernetes session reservation and recovery

In native V1, fresh Store15/Store16 owned sources initialized via `agentsandbox human-sources initialize-native` or `agentsandbox setup prepare` (and owned MySQL 14/15 sources) already include central Kubernetes session reservation support — no legacy `migrate-control` or offline 10→11 migration exists in V1 (`agentsandbox migrate-control` is explicitly refused fail-closed). Follow the [Kubernetes guide](../kubernetes/README.md#configure-session-reservation-v2-policies) for the secret-free tenant-entry example and exact bounds.

The existing `--tenants-file` works for one or several tenants. Its optional
`session_reservation_policy`, `session_recovery_policy` and
`session_control_recovery_policy` are independent typed version 2 policies,
validated/canonicalized before any database opens. Missing/null disables the
corresponding policy; an empty allowlist grants nothing. These fields do not
replace `worker_quota`, `workload_audit_policy`, `audit_capacity_policy` or the
separate held-create policy. Startup configuration is immutable; it cannot
disable audit, tenant isolation or runtime confinement.

Broker recovery retains the same historical broker ID and current broker
authentication. Control recovery instead uses the tenant's shared technical
runner with explicit permission for that historical broker ID, even after all
broker authorities have been decommissioned. Its one route is
`POST /api/v1/kubernetes/session-reservations/{id}/control-recovery`:
Observe/Close/Lookup before effect only, with fresh server-side authorization.
It grants no Reserve/CREATE/start, human permission or workload credential.
Creator remains the historical broker; `control_shared_runner` is the observed
technical actor, not a named person. Close consumes the historical broker/tenant's
cumulative workload audit budget, with no reset on rotation or regrant.

To change/disable these policies or replace the runner secret, stop and drain
the existing control context before constructing the replacement. Editing a
file is not live revocation. Retain exact operations and receipts: authenticated
lookup can return an old Close receipt without a new append or quota release.
Audit failure/saturation keeps Close blocked; preserve data and use the guide's
bounded capacity procedure, without deleting history. No new Broker reservation
HTTP route, launch CLI, real-cluster qualification or production gate follows
from these configuration fields.

## Keep four technical roles separate

| Proof | Permitted scope here |
|---|---|
| `runner` | Trusted control only: issue/rotate/revoke bindings, manage broker grants and directed relay grants, prune expired message bodies. |
| `viewer` | Read broker metadata for its authenticated tenant; no workload administration or relay body access. The runner can also use this technical read route. |
| `broker` workload | Read its own broker entry and submit its own authenticated heartbeat under a current binding and grant. No runner, registry-wide or worker-message rights. |
| `worker` workload | Send under an explicit source→destination/channel grant, read its own inbox and ACK its own messages. No control registry or global metrics rights. |

The gateway derives tenant and role from the presented Bearer proof. There is no free tenant header, query selector or `tenant_id` in these workload DTOs. JSON IDs name resources inside an already authenticated scope; they are not identity proofs. A worker Bearer on a runner-only route does not acquire runner authority.

Human local credentials and OIDC sessions remain separate, as do AI-provider credentials. Neither an IdP administrator nor an ai-guard application role creates a runner or workload credential. These APIs do not establish a named human initiator or authenticate a complete agent/delegation chain. Follow [named access](../identity/README.md) or [SSO](../sso/README.md) for human access.

## Prepare and record a credential operation from the CLI

> [!NOTE]
> **Historical (removed in V1):** `agentsandbox workload prepare|status|apply|resume` and shared technical `runner` credentials were removed in native V1. For V1 owned broker credentials and lifecycle (`enroll`, `rotate`, `revoke`, `resume`, `status`), use `agentsandbox human-sources broker-identity` documented in [Owned federation control](../federation-control/README.md).

Use the Rust operator CLI from the trusted control environment. Build the
current `agentsandbox` binary, prepare storage schema6 or7 as above and keep
the current runner credential in a private file. The command does not obtain
runner authority from a human account or an IdP role.
The runner file uses the current gateway CLI profile:32–512 bytes without
whitespace, optionally followed by one LF. The operation never replaces or
regenerates that existing runner credential.

Copy the [control template](examples/cli-control.json) and one request
template into an operator-owned private directory. The examples are inputs
to configure, not installed identities: replace every `<...>` and example
origin/path. Use the actual authenticated tenant and control namespace from
the approved installation profile. These are equality guards; the server
still chooses the tenant from the runner credential.

| Request template | Values to prepare |
|---|---|
| [Issue](examples/cli-issue.json) | Approved broker/incarnation, future expiry, revision0. The CLI generates the credential ID and secret once. |
| [Rotate](examples/cli-rotate.json) | Same credential ID and subject, explicit current revision and new future expiry. A new secret is generated. |
| [Revoke](examples/cli-revoke.json) | Credential ID and explicit current revision. No new secret is generated. |

For a worker subject, use its approved `worker_id`, `attempt_id` and
`generation:1` under `kind:worker`, matching the existing authorized runtime
attempt. A supplied ID does not establish that attempt or start a worker.
Do not put a tenant, raw key, digest, actor or operation ID in the request
template; unknown fields are refused.

Keep both input and control files private, with existing trusted parents
and mode0600. Keep the operation directory outside projects and directories
imported into workers. Use HTTPS with normal chain/name verification, or a numeric
loopback HTTP origin for local control. For a private CA, set
`ca_bundle_file` to the absolute private-file path of the approved public
certificate bundle, at most64KiB/eight certificates. These explicit roots
replace built-in roots. Never include a CA private key or disable TLS.

The following paths are operator-selected examples. The parent must already
be private; the operation directory must be new:

```sh
AIGUARD_BIN=/absolute/path/to/agentsandbox
AIGUARD_PRIVATE=/absolute/private/operator
"$AIGUARD_BIN" workload prepare \
  --input "$AIGUARD_PRIVATE/issue.json" \
  --control-file "$AIGUARD_PRIVATE/control.json" \
  --output-dir "$AIGUARD_PRIVATE/broker-key-issue"

"$AIGUARD_BIN" workload status \
  --operation-dir "$AIGUARD_PRIVATE/broker-key-issue"

"$AIGUARD_BIN" workload apply \
  --operation-dir "$AIGUARD_PRIVATE/broker-key-issue" \
  --control-file "$AIGUARD_PRIVATE/control.json"
```

`prepare` performs no HTTP. It retains the exact request and, for issue or
rotation, a random credential in the operation's private `credential` file
before any remote mutation. It never prints that secret. Container users
can use `--input -` with stdin instead of a host bind; input remains bounded
to16KiB/five seconds, and control/destination files retain their private
filesystem requirements.

`apply` validates the current explicitly supplied runner, expected origin,
tenant and namespace, then makes one mutation request. There is no automatic
retry. Success reports a recorded historical operation and its durable
receipt, with `current_state:not_observed`; it does not assert that the key
is still active. A binding alone neither grants a broker nor authorizes a
relay channel, distributes a key or starts/stops a worker. Keep these
operations separate under the grants described below. Never mount the
whole operation directory or a runner/SSO credential in a worker.

### Resume, rotate and revoke without discarding state

After a lost response, preserve the whole private operation directory.
Resume that operation explicitly instead of preparing a replacement:

```sh
"$AIGUARD_BIN" workload resume \
  --operation-dir "$AIGUARD_PRIVATE/broker-key-issue" \
  --control-file "$AIGUARD_PRIVATE/control.json"
```

Resume retains IDs, bytes, secret, expiry and CAS. A now-expired request can
still recover an earlier receipt. The current control file may reference a
replacement authorized runner or approved CA bundle, but origin, tenant and
namespace must match the preparation. A preflight followed by a POST is not
an atomic server scope comparison during concurrent trusted-control
reconfiguration; preserve the installation's routing/credential assignment
while performing the operation.

For rotation or revocation, review the corresponding template, set the
actual expected revision, and run prepare/apply with a **different new**
operation directory. A local receipt is historical and cannot discover the
current revision. A409 conflict must be investigated; do not guess a higher
CAS or edit a retained request. Distribute a rotated key only through the
approved consumer configuration and preserve the old operation for audit.
Revocation records credential refusal, not termination of a running process.

Partial preparation is retained and cannot be adopted or repaired by editing
JSON. An apply/resume attempt with an unknown result fails until a validated
receipt is durable locally. `status` can successfully display that retained
local state while leaving the remote outcome explicitly unresolved.
No secret, existing operation, database or partial receipt
is deleted automatically. Retained staging is bounded; an exhausted or
corrupt operation needs operator diagnosis, without deleting evidence to
obtain a successful status. On quota/clock/storage rejection, preserve state
and use the diagnostics below before deliberately resuming.

## Issue, rotate and revoke through the HTTP API

The CLI above handles durable preparation for operators. An authorized integration caller may also prepare a high-entropy private Bearer credential, compute its SHA-256 digest locally and submit **only the digest** in the issue DTO. The gateway does not generate or return the raw credential. Authentication later presents that credential privately over the approved control transport; do not put it in argv, public JSON, logs or screenshots. Keep its source as a private file reference in the trusted caller. No runner, SSO token, engine socket or complete environment belongs in a worker handoff.

All routes below are under `/api/v1`. JSON objects are closed: unknown fields are refused. The gateway's request-body limit is 256 KiB, including JSON escaping/envelope; a body's own limit does not override it. Use `version:1`, canonical lowercase non-nil UUIDs, valid future RFC3339 expiries and SHA-256 hex digests. Workload Bearers must be 32–512 bytes without whitespace. The following is a **request template**, not an installed identity. Replace every `<...>` reference with fresh IDs, the real prepared digest and an intended expiry; do not send placeholders:

```json
{
  "version": 1,
  "operation_id": "<new-operation-uuid>",
  "credential_id": "<new-credential-uuid>",
  "expected_revision": 0,
  "subject": {
    "kind": "broker",
    "broker_id": "<broker-uuid>",
    "incarnation_id": "<new-incarnation-uuid>"
  },
  "sha256_digest": "<sha256-of-private-credential>",
  "expires_at": "<future-rfc3339-time>"
}
```

| Method and path | Runner request fields / result |
|---|---|
| `POST /workload-bindings` | `version`, `operation_id`, `credential_id`, `expected_revision`, `subject`, `sha256_digest`, `expires_at`. New binding uses revision 0; rotation/renewal uses the exact current revision. Returns 201, or 200 on exact replay. |
| `POST /workload-bindings/{id}/revoke` | `version`, new `operation_id`, `credential_id` matching `{id}`, positive `expected_revision`. Returns the durable receipt. |

The alternative worker subject is `{"kind":"worker","worker_id":"<worker-uuid>","attempt_id":"<attempt-uuid>","generation":1}`. It must refer to the existing authorized worker attempt; issuing a key does not create or launch it. V1 has no generation-transition protocol: rotation cannot change the worker, attempt or generation. A binding cannot change its subject. At most 64 credential IDs are retained per subject; rotation of the same binding preserves its credential ID and advances its revision.

Record each new `operation_id` and exact request before transmission. An exact retry returns the original receipt; different durable content under the same operation ID conflicts. Receipts carry `version`, `credential_id`, `revision`, `audit_event_id`, `audit_seq`, `audit_hash` and `replayed`. A receipt proves durable control recording, not credential delivery or execution.

Rotation requires a new unused digest; the replaced raw key stops authenticating. Historical digests remain ownership evidence and cannot be reintroduced after rotation, revocation or expiry. Only renewal of the still-current active key may reuse its digest. Revocation requires the current revision and advances it. Do not reuse another tenant's, human's or control key; ambiguous ownership fails closed. Preserve private preparation, exact request and receipt after a lost response rather than issuing another identity blindly.

## Read the authenticated broker scope

Before associating a Broker proof with an expected control installation, use
`GET /api/v1/brokers/identity` with that same dedicated Broker bearer. The
closed version1 response contains `version`, `tenant_id`,
`control_namespace_uuid`, `schema_version`, `broker_id`, `incarnation_id`,
`credential_id`, `binding_revision` and `grant_revision`. The tenant and
namespace come from the authenticated Store, with schema6 or7. A separate
successful runner request, a local tenant label or matching resource UUIDs
does not authenticate this Broker proof's scope.

The gateway revalidates the binding, grant and control clock in one checked
transaction. A still-authorized broker can read this scope before its first
heartbeat or after the heartbeat lease becomes stale. The read does not emit
a heartbeat, extend a lease or add an audit event; the existing durable clock
floor still applies. Missing/incompatible namespace, revoked/expired proofs
and uncertain control state fail closed. Runner, viewer, human and Worker
credentials cannot use this Broker-only route.

If any identity field contains retained credential material, the entire
envelope is refused with `503 identity_unavailable`; no masked or partial
identity is returned. Review the private credential/configuration rather
than accepting a substituted namespace or retrying blindly.

Compare every expected identity field and keep the response control-private.
The response is a current snapshot, not a signed portable credential, runtime
health check or authorization for a future mutation. Revalidate at the next
action. `broker serve` publishes only with an explicit [presence configuration](../broker/PRESENCE.md)
and preapproved binding/grant; reading identity or self metadata alone does
not publish presence, prove runtime health or complete federation.

## Prepare a broker grant or revocation from the CLI

> [!NOTE]
> **Historical (removed in V1):** `agentsandbox workload prepare|apply|resume|status` was removed in native V1. Manage owned broker grants and revocations offline with `agentsandbox human-sources broker-identity {enroll,rotate,revoke,resume,status}` in [Owned federation control](../federation-control/README.md).

Use the same private control file and `workload prepare/apply/resume/status`
commands as for a credential. The two operations are distinct: issuing a
Broker credential does not grant its authority scope, and granting a broker
does not create or rotate its credential. Keep each preparation in its own
new private directory, outside projects and exports.

These additional V1 actions require the current binary. Existing binding
preparations keep their encoding; an older binary rejects the new broker
actions. Keep the compatible binary and private state available for resume.

| Request template | Values to configure |
|---|---|
| [Broker grant](examples/cli-broker-grant.json) | Broker, matching recorded credential and approved unused incarnation; explicit `expected_revision:null` for the first grant, or the exact positive current grant revision for a replacement; authority list, lease and future expiry. |
| [Broker revocation](examples/cli-broker-revoke.json) | Broker and exact positive current **grant** revision, not its binding or heartbeat revision. |

Replace all placeholders. The grant's authorities are 1–16 unique approved
authority IDs paired with `docker`, `podman` or `kubernetes`; a runtime label
does not install an adapter or establish a connection. The lease is 1–300
seconds. A replacement grant needs a new unused incarnation and matching
credential binding; the CLI never chooses or generates those identities.
Rotating an existing credential preserves its subject and incarnation; it
does not supply the binding for a different incarnation.
For the [presence publisher](../broker/PRESENCE.md), use exactly one authority
matching its operator profile. The general registry supports several.

After configuring the grant template as a private `broker-grant.json`:

```sh
"$AIGUARD_BIN" workload prepare \
  --input "$AIGUARD_PRIVATE/broker-grant.json" \
  --control-file "$AIGUARD_PRIVATE/control.json" \
  --output-dir "$AIGUARD_PRIVATE/broker-grant-operation"

"$AIGUARD_BIN" workload apply \
  --operation-dir "$AIGUARD_PRIVATE/broker-grant-operation" \
  --control-file "$AIGUARD_PRIVATE/control.json"

"$AIGUARD_BIN" workload status \
  --operation-dir "$AIGUARD_PRIVATE/broker-grant-operation"
```

`AIGUARD_BIN` and `AIGUARD_PRIVATE` are the explicit operator paths defined
[above](#prepare-and-record-a-credential-operation-from-the-cli). Preparation
performs no HTTP, generates only the operation UUID, and retains the exact
request without creating a `credential` file. Apply authenticates the current
runner and checks the expected tenant/namespace before using the fixed grant
or revocation route. It records a validated historical receipt, not current
broker readiness or runtime health.

On a lost response, preserve the directory and run `workload resume` with the
same `--operation-dir` and current `--control-file`. It resubmits the same UUID
and request, rather than choosing a new CAS or incarnation. Recovering a
historical receipt does not renew an expired grant. A CAS conflict requires
examining the current trusted registry and preserving the old preparation;
do not edit its request or receipt to force a retry.

For revocation, prepare the revocation template in another new directory and
use the same commands. Revoking a broker grant removes its registry/presence
authority; it does not prove that its workers stopped, release their quota,
or revoke a separate workload binding. Follow the broker stop and runtime
reconciliation procedures for execution. No automatic regrant or renewal is
performed.

## Grant a broker and interpret its heartbeat

After preparing the broker binding, a runner grants that broker's authority scope. This registry is distinct from the local `broker serve --config` Registry2. An authority object has the form `{"authority_id":"<approved-authority-id>","runtime_kind":"docker"}`. Its `authority_id` is a bounded label (1–256 bytes, no controls), paired with `runtime_kind:docker|podman|kubernetes`. It is not a runtime connection or an installed Kubernetes adapter. Historical authority ownership cannot be transferred to another broker or runtime kind by editing a grant.

| Method and path | Proof and closed request |
|---|---|
| `POST /brokers/grants` | Runner: `version`, `operation_id`, `broker_id`, `expected_revision` (`null` initially, exact positive current grant revision afterward), `credential_id`, `incarnation_id`, `authorities` (1–16 unique authority IDs), `lease_seconds` (1–300), future `not_after`. Serialized grant ≤16 KiB. Returns 201, or 200 on replay. |
| `POST /brokers/{id}/revoke` | Runner: `version`, `operation_id`, `broker_id` matching `{id}`, positive `expected_revision`. |
| `POST /brokers/heartbeat` | Broker: `version`, `operation_id`, `expected_heartbeat_revision`, `incarnation_id`, `sequence`. |
| `GET /brokers/self` | Broker: no body or scope selector; returns its own `BrokerViewV1`. |
| `GET /brokers/identity` | Broker: no body or scope selector; returns the authenticated tenant/control namespace and exact current broker credential/grant revisions. |
| `GET /brokers?limit=50` | Technical viewer or runner: limit 1–100, default 50; optional `cursor` is the exact broker UUID returned as `next_cursor`. Returns `version`, `items`, `next_cursor`. |

A new grant uses a previously unused incarnation UUID and a matching broker binding. Replacing a grant also requires a new incarnation and matching subject/binding; rotating a credential alone does not invent a new incarnation. Compare the durable grant revision, not a cached guess. A heartbeat carries the exact current heartbeat revision, the grant's incarnation and the next sequence (first 1, then previous+1). Heartbeat replay still requires a current authenticated binding and unexpired/unrevoked grant; a previous receipt does not restore authority. Runner mutations and heartbeat receipts contain broker metadata, grant/heartbeat revisions, operation/input hash and audit sequence/hash, with `replayed` explicitly reported.

`last_heartbeat.heartbeat_provenance:"declared"` describes the broker assertion. `reception_provenance:"observed"` and `received_at` describe the gateway's reception, not a runtime effect. `lease_expires_at` is bounded by both reception plus the configured lease and `not_after`. Views expose `state` (`unseen`, `current`, `stale`, `expired`, `revoked`, `clock_uncertain`), `evaluated_at` and `runtime_inventory_complete:false`. A stale broker means its lease is no longer current; it does not mean zero workers, stopped workers, released quota or a complete runtime inventory. Preserve last known facts and investigate the same authority.

## Read workers across registered brokers

> **Retired in V1:** The technical route `GET /api/v1/federation/workers` (shared `viewer`/`runner` credentials) and the composite `GET /api/v1/human/federation/workers` route were retired in native V1 (`route_gate` returns `503 identity_unavailable`). In V1, use the nominative human routes **`GET /api/v1/human/workers`** (`read_worker_registry`) and **`GET /api/v1/human/owned/brokers`** (`read_broker_registry`), or the **Supervision** view in the nominative dashboard ([supervision guide](../supervision/README.md)).

The descriptive association fields (`launch_broker`, `observation_broker`, `in_current_grant`, `runtime_matches`) remain carried by `GET /api/v1/human/workers` (`src/broker_registry/federation.rs`), preserving historical authority ownership without claiming runtime inventory, execution proof, or multi-host federation.
visible.

Pages are bounded to 1–100 rows (default50) and 512KiB. A byte-limited page may
contain fewer rows; continue with its exact UUID `next_cursor`. Each page is
coherent, but the live keyset traversal is not a frozen snapshot of all pages
or a tenant total. Errors remain errors; the UI preserves its last successful
page as stale and offers retry. This metadata view does not qualify remote
broker connectivity, runtime relay transport or the 100-worker target.

The unified workers view for named human/SSO access remains required and open.
It needs an explicit applicable permission with audit and revocation;
`read_metadata` or `read_broker_registry` alone does not imply this right.
No human permission is broadened by this technical endpoint.

## Authorize directed messages

A runner explicitly grants one source endpoint → one different destination endpoint + channel inside its tenant. Same tenant does not imply permission; reverse traffic needs another grant. Endpoints have `worker_id`, `attempt_id`, `generation:1`. Both must have current valid workload bindings and be recorded Running with a container identity and held quota under active control. These checks do not themselves supply the missing runtime transport.

| Method and path | Proof and closed request |
|---|---|
| `POST /relay/grants` | Runner: `version`, `operation_id`, `grant_id`, `source`, `destination`, `channel`, `expires_at`. Channel1–64 ASCII alphanumeric/`-_.`; expiry after now and within 24 hours. Returns 201, or 200 on replay. |
| `POST /relay/grants/{id}/revoke` | Runner: `version`, `operation_id`, `grant_id` matching `{id}`. Revocation also blocks delivery of already queued content. |
| `POST /relay/messages` | Source worker: `version`, `operation_id`, `grant_id`, `ttl_seconds`, `body` (a string). No tenant/source selector. Returns 201, or 200 on replay. |
| `GET /relay/messages?limit=32` | Destination worker: limit 1–32, default 32; optional nonnegative `after` uses the returned `next_after`. Returns `version`, `items`, `next_after`. |
| `POST /relay/messages/{id}/ack` | Destination worker: `version`, `operation_id`, `message_id` matching `{id}`. |
| `POST /relay/messages/{id}/prune` | Runner: `version`, `operation_id`, `message_id` matching `{id}`; only after message expiry. Removes the body, retaining metadata/tombstones and audit. |
| `GET /relay/retention?limit=32` | Runner or viewer: limit 1–100, default 32. Returns scoped retained usage, expired bodies still retained and the applied policy, without any body. See [retention budgets](../relay/RETENTION.md#diagnose). |

For example, the **public send DTO template** is `{"version":1,"operation_id":"<new-operation-uuid>","grant_id":"<authorized-grant-uuid>","ttl_seconds":60,"body":"Public example: report is available."}`. Replace IDs before use. An ACK or prune request uses its own new operation UUID; `message_id` comes from the send receipt's `resource_id` or the inbox metadata. Relay receipts contain `version`, `operation_id`, `resource_id`, `audit_seq`, `audit_hash`, `replayed`.

| Relay bound | Current limit |
|---|---|
| Nonempty UTF-8 body | 65536 bytes (64 KiB), before JSON escaping |
| Message TTL | 1–3600 seconds, additionally capped by grant expiry |
| New sends per grant | 60 in the preceding 60 seconds, durably checked |
| Retained bodies | Shipped policy: per tenant 1024 messages and 16 MiB; per sender and per directed grant 128 messages and 2 MiB, [configurable per tenant](../relay/RETENTION.md#configure). Acknowledged/expired bodies count until removed: expired bodies are released by later sends (at most 8 per send) or by explicit prune. See [retention budgets](../relay/RETENTION.md). |
| Inbox page | At most 32 items and 2 MiB encoded JSON budget |

Bodies are tenant business data stored in its database. Audit records message metadata, hashes and sizes, never a duplicate of the body. Known-secret and structured redaction checks reject bodies that would need masking, but this is not permission to send secrets or a guarantee to recognize every secret. Do not put credentials or sensitive tokens in messages.

Every inbox page that delivers content is audited durably before it leaves control; an empty page writes nothing. A page includes each message's `sequence`, `metadata` and `body`; metadata identifies both endpoints/channel, expiry, body hash/size and ACK/prune state. Continue with the returned cursor under the same identity; a page is not a snapshot or total. Delivery rechecks the grant and current endpoint authority. Expired/revoked grants and revoked or terminated endpoints stop delivery of queued messages too. An ACK records the recipient's acknowledgement, **not execution or an effect**, and does not prune the retained body unless the operator enabled `release_on_ack` in the tenant's [retention policy](../relay/RETENTION.md#release-of-retained-bodies).

Record exact operation IDs and requests for retries. Idempotence is not a permission bypass: send/ACK replays revalidate the current worker proof, grant and endpoints. A rotated binding with the same credential ID preserves that identity, but a different credential ID changes send/ACK identity and cannot assume its replay. Grant replay also requires currently authorized endpoints; runner revoke/prune retain their own exact replay rules. Do not use an old receipt to bypass current refusals. No automatic regrant, restart or cross-tenant routing occurs.

## Diagnose, stop and preserve state

| HTTP result | Interpretation and next action |
|---|---|
|401 | Missing, ambiguous header, invalid, expired or revoked Bearer proof. Workload authentication uses `authentication_required`; a worker proof on a runner-only route is refused by the legacy control-key guard, whose error may be a plain JSON string without that code. Check the private file and route's required role without printing the key. |
|403 `workload_forbidden`, `relay_forbidden` or `relay_expired` | Proof, scope, grant, endpoint or expiry does not authorize this exchange. Correct authority through the trusted control, without broadening network access. |
|400 invalid workload/relay request | Check closed fields, UUIDs, path/body IDs, revisions and limits. |
|409 `workload_conflict`, `broker_conflict`, `relay_conflict` | CAS revision or operation content differs, or an immutable identity/authority would change. Preserve and compare the original request/receipt. |
|429 `audit_workload_budget_exhausted` / `audit_write_budget_exhausted` | Cumulative capacity refusal with `retry_action:"contact_operator"`; preserve state and inspect occupancy/reserves. |
|429 `relay_rate_limited`, `relay_sender_capacity_exhausted`, `relay_grant_capacity_exhausted`, `relay_capacity_exhausted`, `issuance_busy`, I/O admission refusal | Respect the applicable rate/concurrency bound. Relay refusals name their `scope` and `retry_action`; sender and grant refusals also report the sender's own usage ([retention budgets](../relay/RETENTION.md#refusals)). Follow `retry_action`: `retry_after_release`, `retry_after_window` or `contact_operator`. Retry only the same intended operation after resolving the cause. |
|503 `control_clock_uncertain` | UTC precedes durable authorization evidence; `retry_action:"contact_operator"`. Preserve state and repair/reconcile the trusted clock. Never treat the result as an empty inbox or no brokers. |
|503 identity/storage/schema unavailable | Check schema 6/7, unambiguous credential ownership, integrity and required storage. An unavailable tenant source is not proof of absence; no identity substitution or viewer fallback. |

The schema6/7 UTC floor is derived from durable audit reception evidence. Authorization/expiry comparisons use millisecond UTC precision; this does not claim detection of cross-request rollback within one millisecond, trusted SSH/SSO time, or a general clock guarantee. Actual reception timestamps remain actual observations; the floor does not fabricate a later `received_at`. A clock refusal does not authorize editing timestamps or durable floor tables.

Before maintenance, revoke intended relay/broker authorities and workload bindings through their separate authorized operations, retain requests/receipts, and stop jobs through the [broker's supported procedure](../broker/README.md#stop-restart-and-maintain-the-installation). Revocation is not a runtime stop observation or a quota release. Preserve existing enforcement even when control becomes unavailable. Restart only the same intended installation after checking ownership, storage and clock; budgets, revocations and historical key ownership survive restart. Keep private backups, bindings, broker journal, tenant data and runtime evidence together. No command here supplies federation, automatic service installation, safe supervision reactivation or destructive cleanup.

The exact DTOs and limits are in [workload.rs](../../../src/workload.rs), [broker_registry.rs](../../../src/broker_registry.rs) and [relay.rs](../../../src/relay.rs); routes are in [api/workload.rs](../../../src/api/workload.rs), [api/brokers.rs](../../../src/api/brokers.rs) and [api/relay.rs](../../../src/api/relay.rs). Policy consumers are [gateway_config.rs](../../../src/gateway_config.rs), [main.rs](../../../src/main.rs) and [audit/capacity.rs](../../../src/audit/capacity.rs).

## Enable named worker registry reads

The technical federation projection retains its existing512KiB/WorkerV1 contract. The separate human administrative whitelist requires explicit schema9→10, `read_worker_registry` and a human context; see [named worker registry reads](../identity/WORKERS.md). Update every product consumer together and preserve historical backups, identities, enforcement anchors and consumed claims. Migration adds no execution activation, credentials or default permission. Historical authority association is not physical launch attribution; the mandatory personal-attribution journey remains open.
