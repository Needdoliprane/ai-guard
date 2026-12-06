# Named local access

[Français](README.fr.md) · [Setup index](../README.md) · [Local workstation](../local/README.md) · [OIDC](../keycloak/README.md)

Use a named local account to inspect explicitly authorized resources without an identity provider. A human credential is separate from the technical runner/viewer credentials and from Codex or Claude authentication. Membership in a tenant does not grant access to all its sessions. This guide covers local account maintenance and read/export access; the [engineering ledger](../../engineering/CURRENT_STATE.md) records implementation and qualification separately.

<a id="native-sqlite-v1"></a>

## Initialize a named operator on a fresh V1 SQLite Store

Use the same trusted binary for initialization, the gateway and the CLI.
Choose an existing private parent directory owned by your account with
mode `0700`, and an unused absolute destination below it. Replace the
example name, organization and paths. Use your approved gateway policy
file, such as `policies/default.json` from the distribution.

```sh
AIGUARD_BIN="/absolute/path/to/agentsandbox"
AIGUARD_PRIVATE="/absolute/private/ai-guard"
AIGUARD_INSTALLATION="$AIGUARD_PRIVATE/v1-local"
AIGUARD_POLICY="/absolute/path/to/policies/default.json"

"$AIGUARD_BIN" human-sources initialize-native \
  --output-dir "$AIGUARD_INSTALLATION" --tenant-id local \
  --initial-operator-name "Alice" --initial-operator-organization "engineering"

"$AIGUARD_BIN" gateway --listen 127.0.0.1:8787 --jev-backend rust-rules \
  --human-source-mode owned_sources \
  --tenants-file "$AIGUARD_INSTALLATION/tenants.json" \
  --human-sources-manifest "$AIGUARD_INSTALLATION/closure/manifest.json" \
  --human-control-config-revision 1 --policy "$AIGUARD_POLICY"
```

After initialization succeeds, the foreground gateway opens the published
installation. In a second terminal, set the same `AIGUARD_BIN` and
`AIGUARD_INSTALLATION` variables and verify the identity.

```sh
"$AIGUARD_BIN" human identity --gateway http://127.0.0.1:8787 \
  --credential-file "$AIGUARD_INSTALLATION/closure/initial-operator/credential"
```

For an offline check of the new tenant registry, run
`ai-guard-diagnose --tenants-file "$AIGUARD_INSTALLATION/tenants.json"`.
Use `--oidc-config` when inspecting an SSO configuration.

After an ordinary stop, reopen with the same gateway arguments. Keep the initialized
directory on a startup refusal or interruption. An existing or partial
destination is preserved and refused by the initializer.
[Backup and restoration](../human-sources-maintenance/README.md#v1-backup-restore)

The initializer prints paths and a control revision. Open the private
credential via `--credential-file` or the trusted human sign-in form.
By default the initial account is the tenant administrator: one local
membership with `read_metadata`, `read_content`, `read_tenant_metadata`,
`manage_memberships`, `manage_grants`, `read_broker_registry`,
`read_worker_registry`, `read_memberships`, `read_configuration`,
`launch_session`, `send_session_message`, `stop_session` (which the
administrator holds so that it can assign it to other members) and
`settle_execution`. `human identity` offers a personal context
(`read_metadata`, `read_content`, `launch_session`, `send_session_message`,
`stop_session`) and an administration context with all thirteen.
`--initial-operator-capabilities` records instead an exact, explicit
comma-separated set of known capabilities (for example
`read-metadata,launch-session,approve-launch,approve-egress`); an unknown value
or an empty set is refused. It is the only way to grant `export`,
`approve-launch` or `approve-egress` at installation: on native formats only a
holder can delegate an approval capability, so without them in this set nobody
could ever approve a launch or an egress. The report and
`closure/initial-operator/receipt.json` print the committed membership's set.
The bootstrap is attributed to the declared `trusted_control` installer of
this installation and effective local UID: its attribution is `declared`,
never a credential, and no authentication path produces that actor. Creating
further accounts and credentials online from the dashboard is not available
yet. An empty resource list is expected before resources are explicitly
authorized; the session journey still requires an authorized launch target.
The loopback SQLite startup, sign-in and same-source reopen were exercised on
macOS ARM64 on the dated candidate, which predates this administrator default
and the `trusted_control` attribution.
[Validation](../../engineering/VALIDATION.md#28-novembre-2026--démarrage-sqlite-natif-et-connexion-locale-après-redémarrage)

For the containerized path, the first start uses `up --initialize-new`
with the operator name and organization, a new project and an empty
volume. Its private host credential is `native-local/credential` under
the selected configuration directory. Docker and Podman qualification
remains separate. [Local Compose guide](../local/README.md#create-the-stack-configuration)

## Historical identity maintenance

The following storage preparation, offline provisioning and registry procedures
apply to the binaries and formats that preceded V1. They preserve the provenance
of the earlier [owned source validation](../../engineering/evidence/2026-11-13/human-sources-operator/README.md) and its
[adoption workflow](../human-sources-maintenance/README.md#adopt-existing-human-sources).
For a new installation, follow the [native V1 SQLite steps](#native-sqlite-v1).

### Prepare storage and authority

**Historical (retired in V1).** The pre-V1 `migrate-control`, `human provision`, `human resume-provision` and `human apply` offline commands were removed from the V1 CLI. Native V1 starts fresh on SQLite Store15 via `agentsandbox human-sources initialize-native` (host path) or `agentsandbox up --initialize-new` (Compose volume) as shown in [Native SQLite V1](#native-sqlite-v1) above. Keep any legacy pre-V1 schema 1–14 databases archived read-only; do not attempt in-place migrations with the V1 binary.

### Provision an account and retain its recovery

**Historical (retired in V1).** Offline `human provision` and `human resume-provision` were removed from the V1 CLI. In native V1, enroll the initial local tenant administrator with `agentsandbox human-sources initialize-native` (or `agentsandbox up --initialize-new`), and enroll additional local content readers with `agentsandbox human-sources provision-local-reader` (with the control stopped). Keep each user's credential file `0600` under a private parent outside any executed workspace.

### Grant resources explicitly

**Historical (retired in V1).** Offline `human apply` was removed from the V1 CLI. In native V1, the initial local account created by `initialize-native` / `up --initialize-new` holds the tenant administration capabilities (`manage_grants`, `manage_memberships`, etc.), and delegated share management (`manage_grants`) is performed through the authenticated V1 human APIs and the **Ressources → Gérer les partages** dashboard editor (with Rust server-side delegation checks). Do not edit SQLite projections directly.

### Authorize named broker registry readers

**Historical (retired in V1).** Pre-V1 sequential `migrate-control` (5→6→7), `human provision --capabilities read-broker-registry` and `human apply` commands were removed from the V1 CLI. Native V1 Store15/16 installations include the owned human broker registry (`GET /api/v1/human/owned/brokers`) from creation.

`read_broker_registry` is a separate administration capability for infrastructure metadata across the authenticated tenant. It does not expose resource content, raw broker grants, credentials, worker inventory or export. Existing `read_tenant_metadata` keeps its organization filter. Only trusted control authority (or native initialization / OIDC manifest + verified-claim ceiling) may introduce or reactivate this tenant-wide capability; an organization administrator with `manage_memberships` may retain or remove it on an existing membership, never add or reactivate it. OIDC additionally requires the explicit verified-claim ceiling described in the [SSO guide](../sso/README.md#opt-in-to-broker-registry-reads).

After the intended control services reopen, authenticate normally and choose a currently offered **administration** context containing `read_broker_registry`. The dashboard exposes **Brokers** and **Brokers enregistrés du tenant.**; a context with only this capability opens that view directly. It does not automatically read resources, events, exports or their SSE stream. There is no `human brokers` CLI or broker command in the foreground SSO CLI; use the dashboard or the [human HTTP contract](../../api.md#registre-brokers-humain--human-broker-registry). Never enter a runner key in the browser.

The table and **Détails du broker** show the server evaluation time, current incarnation, grant/heartbeat revisions, declared authorities, last heartbeat reception, expiry and durable read receipt. **Bail courant** means the recorded lease is current; it is not proof of a running worker. **Heartbeat d’une ancienne incarnation** preserves the last received assertion without attributing it to a new incarnation. A successful empty page means no registered row at that position and evaluation time, never zero runtime activity. Rows come from real enrolled brokers ([federation control](../federation-control/README.md)), not synthetic events or manually edited SQLite.

Pagination is live, at most 100 rows and 256 KiB per response; the dashboard requests 25. Changes can occur between pages, and no total or snapshot is supplied. Keep the exact opaque cursor with the same context, authorization version and limit. The server traversal budget is 1000 pages/16 MiB within the context's absolute lifetime of at most 300 seconds. This is a traversal bound, not a replenishable audit allowance.

**Actualiser** rereads the selected view. Automatic refresh is triggered at most every 30 seconds while Brokers is visible; network latency, queueing, a suspended browser and a disconnected control can extend the time before any result. This is no response or permission-withdrawal deadline. A 403 removes rows, details and cursors and offers **Relire mes accès**. Changing context, leaving Brokers or disconnecting aborts its reads and clears its page; late responses cannot refill the old view.

Each page, including an empty one, requires a durable receipt sharing the existing human tenant/principal audit budgets. Authorization, bounded projection and receipt commit in one Store transaction; the route reauthenticates before publication. A receipt records the read, not proof of delivery, execution or an externally signed checkpoint. An audit failure returns no page. A 429 `audit_read_budget_exhausted` with `contact_operator` requires intervention, not timer retries. The dashboard retains any previous page as dated/stale and stops automatic reads even through visibility changes or reselection. Preserve database, policy and receipts, inspect occupancy/reserves and repair the cause. After intervention use **Relire après intervention de l’opérateur** for one explicit attempt; a current success permits refresh again. Temporary capacity/transport failures remain distinct. Never delete audit, rotate credentials or reset storage to recover capacity.

This registry view does not qualify multi-broker transport, federation, worker/session aggregation, runtime completeness, capacity 100 or a production release. It changes no quota or billing contract: allocation remains nonbillable, and unobserved usage remains unknown. See the engineering records for the actual validation scope of the matching sources.

## Human-context capacity

The gateway reserves a fixed share of its human-context registry for each tenant declared and validated in its trusted configuration. The total remains 4096 live contexts. With two configured tenants, each has 2048 places; an idle tenant's share is not lent to another. For `N` tenants, each share is `4096 / N` rounded down, with one additional place for each of the first `4096 % N` tenant IDs in sorted order. Empty, duplicate, invalid or more than 4096 tenant configurations are rejected. A request cannot register an unknown tenant.

The existing bound of 64 contexts still applies to the same principal or credential across all tenants. Credential rotation does not grant that principal another 64 places. Tenant membership, personal/administration modes and permissions still come from Rust authorization; a header or JSON field cannot freely select a tenant. A tenant's share does not guarantee 64 contexts for every one of its users.

If some authorized contexts cannot obtain a place, the identity response can return the available contexts with `contexts_complete=false`. Those contexts remain usable within their permissions: a full tenant A share does not hide an available tenant B context for a person belonging to both. A partial response is not a complete membership inventory and does not mean no activity or lost rights. If capacity prevents every context for that identity, the route returns 429 `capacity_exhausted` with `retry_action:"retry"`. Wait for expiry or ask an authorized administrator to remove unnecessary memberships, then read identity again. Authentication and audit failures keep their own errors; in particular, a revoked local credential returns 401 `identity_revoked` with `authenticate`.

Contexts still last at most 300 seconds, bounded by the authentication proof. Reading identity again does not renew an existing binding: its ID, authorization version and expiry stay unchanged. Expiration, revocation, read revalidation and encrypted cursors retain their existing behavior. Never rotate credentials, reset storage or delete audit to recover capacity.

This partition applies only to the gateway's in-memory human-context registry. It reserves no CPU, ingress, Store I/O or OIDC transaction capacity and promises no throughput, latency or overall SSO/cloud availability. The [engineering ledger](../../engineering/CURRENT_STATE.md) records the matching source, tests and remaining qualification; this guide is not evidence of a pass.

## Read from the CLI

Use the running gateway’s origin and the named operator’s credential file. For Compose, use `native-local/credential` under the host configuration. The CLI verifies HTTPS and accepts local HTTP on a literal loopback IP such as `127.0.0.1`. It disables ambient proxies, redirects and automatic retries.

For an HTTPS gateway signed by an approved private CA, add `--gateway-ca-file /absolute/approved/gateway-ca.pem` to each `human identity`, `resources`, `events`, `export` and `resume-export` command. Use a checked certificate-only public PEM bundle, at most 65536 bytes and 8 certificates, in a protected directory. A private `0600` file or a read-only `0444` projection is supported; mutable aliases, links, untrusted ownership/ancestors and unsupported ACLs are refused. The bundle replaces the built-in roots for this gateway client, preserving chain, SAN and validity checks. Without the option, the existing embedded WebPKI trust is unchanged. The option requires HTTPS and does not change system, browser or OIDC-provider trust.

```sh
AIGUARD_GATEWAY="https://approved-gateway.example.invalid"
AIGUARD_GATEWAY_CA="/absolute/approved/gateway-ca.pem"
AIGUARD_CREDENTIAL="$AIGUARD_INSTALLATION/closure/initial-operator/credential"
"$AIGUARD_BIN" human identity \
  --gateway "$AIGUARD_GATEWAY" --gateway-ca-file "$AIGUARD_GATEWAY_CA" \
  --credential-file "$AIGUARD_CREDENTIAL"
```

Replace that nonfunctional example origin and CA path with the operator-approved values. The CLI loads one immutable trust snapshot per invocation; replacing the file does not change an in-flight command. A retained export binds the exact bundle bytes as well as the gateway, credential and context. Keep the same bytes for `resume-export`, including when moving the bundle to another checked path. A changed bundle requires a new explicit export into a fresh destination; retain the unresolved preparation. `gateway CA configuration is invalid or unavailable` means the file or PEM must be corrected before retrying. `--gateway-ca-file requires an HTTPS gateway origin` means the selected transport is incompatible. A connection/TLS refusal never disables verification or falls back to another trust source.

```sh
AIGUARD_GATEWAY="http://127.0.0.1:8787"
AIGUARD_CREDENTIAL="$AIGUARD_INSTALLATION/closure/initial-operator/credential"
"$AIGUARD_BIN" human identity \
  --gateway "$AIGUARD_GATEWAY" --credential-file "$AIGUARD_CREDENTIAL"
```

Copy an exact context ID offered by that response. The control derives its tenant, organization, mode and capabilities from the authenticated identity. A context ID cannot authenticate a request. Personal and administration are distinct modes, and administration is offered only when authorized. Contexts last at most300seconds and do not renew implicitly.

```sh
AIGUARD_CONTEXT="exact-context-id-from-human-identity"
"$AIGUARD_BIN" human resources \
  --gateway "$AIGUARD_GATEWAY" --credential-file "$AIGUARD_CREDENTIAL" \
  --context "$AIGUARD_CONTEXT" --limit 25
```

Use an actual resource ID returned there, and explicitly choose metadata or content:

```sh
AIGUARD_SESSION="authorized-session-id"
"$AIGUARD_BIN" human events \
  --gateway "$AIGUARD_GATEWAY" --credential-file "$AIGUARD_CREDENTIAL" \
  --context "$AIGUARD_CONTEXT" --resource-kind session \
  --resource-id "$AIGUARD_SESSION" --view metadata --limit 25
"$AIGUARD_BIN" human export \
  --gateway "$AIGUARD_GATEWAY" --credential-file "$AIGUARD_CREDENTIAL" \
  --context "$AIGUARD_CONTEXT" --resource-kind session \
  --resource-id "$AIGUARD_SESSION" --view metadata \
  --output-dir "$AIGUARD_PRIVATE/alice-session-export"
```

CLI reads paginate with the exact opaque `next_cursor` and unchanged selection. No total is inferred from one page. Each returned batch requires a durable nominative read receipt; that receipt proves control recording, not delivery or complete audit-chain verification. Metadata excludes commands, prompts/results and free-text decision reasons; content needs separate rights. Export additionally needs export permission.

Export publishes a new private destination. Its client budget is25pages,4MiB and60seconds from the initial preparation; resuming does not reset that deadline. An incomplete result remains explicit. Retain the adjacent `.preparing` directory after failure. `human resume-export` takes the same gateway, credential file, context and final output directory; it verifies the retained selection. Once60seconds have elapsed, an incomplete export cannot resume even if its300second context remains valid. An expired budget or refused/expired context requires a newly authorized explicit export into another fresh destination, while retaining unresolved files.

## Dashboard and failures

Select named local access in the dashboard connection form, enter only the personal credential using your private credential viewer, then select one of the offered contexts. The credential remains separate from the legacy viewer connection. Switching identity/mode/context removes previous data, cursors and exports. The resource list and real-time events use the same Rust authorization as the CLI; the browser never accesses a container engine.

| Result | Operator or user action |
|---|---|
|401 authentication refusal | The human session closes. Check active credential/account and reconnect explicitly. |
| Context expired/revoked | Discard that context's data and cursors; read identity again and choose a currently offered context. |
| Resource not found/refused | Check explicit resource rights. An inaccessible identifier does not reveal whether another user owns it. |
|503 `migration_required` | Preserve the source and check that the binary, configuration and format match. V1 installs on a new private source. |
|429 `audit_read_budget_exhausted`, `contact_operator` | Stop automatic retries and ask the operator to inspect the durable audit budget. |
| Other 429 capacity or page limit | Follow the stated retry/reduce-page action; do not widen permissions. |
| Audit/storage unavailable | Reads requiring audit fail closed. Repair storage/capacity before retrying. |

The SSE client resumes only after a complete validated frame. Retries may duplicate events; possession of a cursor proves neither delivery nor download. Revocation stops future authorized reads, not bytes already received. Local identity, OIDC identity, workload identity and AI-provider authentication remain independent concerns.

## Audit budgets and stream capacity

The commands and figures specific to older schemas below retain their original validation scope.

Human identity, resource, event and export reads require their own durable receipt.
Delivered SSE batches also require a receipt; empty SSE polls do not. Their
cumulative budgets are shared by all credentials, contexts and sessions of the
same canonical principal within a tenant. Reconnecting, rotating a credential or
restarting the gateway does not restore the budget. Local and OIDC identities
remain distinct; the product does not infer that they identify the same person.

With no explicit policy, the event and payload-byte capacities each allocate:

| Admission | Default limit or reserve |
|---|---|
| All human receipts in a tenant | Half of physical capacity |
| One principal's human receipts | One eighth of physical capacity |
| Reserve for control, protected from ordinary ingestion, human and workload receipts | One quarter of physical capacity |
| Reserve for identity maintenance, protected from ordinary, control, human and workload writes | One eighth of physical capacity |

Reserves are subtracted from the actual total occupancy; ordinary events already
stored still consume capacity. Identity maintenance includes revocation and other
authorized identity changes, so that reserve is finite too. Bytes count the exact
prepared UTF-8 payload stored in the audit, rather than response bytes or SQLite
file size. The physical payload limit is 256 MiB; `--max-events` sets the event
limit. Very small automatic capacities that cannot represent protected human
budgets disable new human reads explicitly, without raising the physical limit
or invalidating existing storage. Ordinary human reads require validated schema5–10;
broker registry reads require7–10, worker registry reads require10, and both consume the same cumulative human budgets.

For schema5–10, ordinary ingestion stops at physical capacity minus both
reserves, in events and bytes independently. Trusted control facts, decisions,
typed control mutations and offline genesis records may use the control share
but stop before the identity reserve. Identity maintenance may use the remaining
physical capacity. The authenticated Rust route or typed control method selects
this class; `kind`, provenance and other payload labels cannot select it.
The [closed control-event route](../../api.md#ingestion-et-faits-du-contrôle--ingestion-and-control-facts)
accepts the three fixed D5 audit kinds only through runner delivery. Their
descriptive receipts do not prove retirement or authorize an execution.

This admission change uses the existing policy and durable audit occupancy;
it does not migrate or reset the database. A valid historical audit already above
the new ordinary threshold remains readable and exact replays remain idempotent;
new ordinary writes are refused. Existing occupancy can also leave no control
share available. Preserve it and inspect the actual limits rather than deleting
records or changing credentials. `429 audit_write_budget_exhausted` with
`contact_operator` is cumulative and has no timer retry.

[audit-capacity.json](examples/audit-capacity.json) gives the resolved defaults
for `--max-events 100000`. In native V1 (`--tenants-file`), place the JSON
object in each relevant tenant entry's optional `audit_capacity_policy` field
instead (the legacy single-tenant `--audit-capacity-file` flag and offline
`human provision`/`resume-provision`/`apply` commands were removed in V1). Keep
all other fields and existing data paths. Use the same intended policy and
`--max-events` across consumers. Policy changes never clear previously recorded
usage. Start-up diagnostics print the resolved policy, its source and
fingerprint, without proving free capacity.

`429 audit_read_budget_exhausted` with `retry_action:"contact_operator"` is a
cumulative refusal: do not retry on a timer. Preserve the database, policy and
incomplete exports, then ask the operator to inspect occupancy and policy. An
explicit increase can permit further reads only if physical capacity and
reserves allow it. No qualified archive/purge operation is supplied here;
deleting events or restarting is not recovery. Physical exhaustion or unavailable
mandatory storage remains503. A neighboring unavailable profile may produce a
partial identity response; it must not be treated as proof that access vanished.

The dashboard preserves this 429 and `contact_operator` action when its human
identity preflight reaches the budget refusal, including when the configured
capacity disables human reads. It supplies a fixed local message and no
`Retry-After` header. Temporary transport failures and unrecognized preflight
errors remain 503 `identity_unavailable` with `retry`; they do not establish that
the durable budget is exhausted.

Human SSE admission allows four live streams per canonical principal and
24 human streams per tenant, within the existing shared total32. Eight places
remain available to technical streams when the human pool is full. These fixed
admission bounds are separate from Store I/O permits and receipt budgets. Close
unused streams before retrying a concurrency refusal. A retained Body keeps its
permits until drop, including after a terminal error or observed EOF; a client
that does not poll can occupy its share. Every poll still rechecks expiry and
revocation. These bounds do not establish a limit on all HTTP sockets or an
autonomous eviction guarantee.

## Enable the human rights capabilities

**Native V1:** Fresh SQLite Store15 installations created with `human-sources initialize-native`, `up --initialize-new`, or `setup prepare` automatically carry the `human_rights_v2` identity marker and the full `session_prepare_v1` catalogue from creation. The legacy offline maintenance commands `migrate-human-rights` and `human-sources human-rights install|resume` (as well as `--human-sources-activation`) were retired and removed from the V1 CLI.

Seven capabilities belong to the human-rights model: `read_memberships`, `read_configuration`, `approve_egress` and `settle_execution` (administration contexts), plus `launch_session`, `send_session_message` and `stop_session` (personal contexts). Owned MySQL stores currently serve `ResourcesRead` and `EventsReadMetadata` only and do not expose these additional operations.

### Already adopted owned stores (formats 14 and 15)

**Retired in V1.** Pre-V1 adoption (`human-sources prepare|apply`) and in-place marker installation (`human-sources human-rights install|resume` with `--human-sources-activation`) were removed in V1. New V1 installations start directly on Store15 with all required markers installed.

An organization administrator holding `manage_memberships` can retain or remove control-only capabilities (`read_memberships`, `read_configuration`, `launch_session`, `send_session_message`, `read_broker_registry`, `read_worker_registry`) via the dashboard membership editor, but can never add or reactivate them; `approve_egress`, `approve_launch` and `settle_execution` can only be delegated within the organization by an administrator whose active membership holds them (a right removed from oneself cannot be self-reactivated). `stop_session` follows the same ceiling; stopping a native session (`POST /api/v1/human/owned/sessions/{session_id}/stop`, [API](../../api.md#arrêt-humain-dune-session-native--human-stop-of-a-native-session)) requires a personal context (the session initiator can stop without it, and a holder can stop only a session whose grant shares `metadata` with them in the same tenant and organization). A capability alone opens no view or mutation: the gateway revalidates membership, OIDC ceiling and resource permissions on every request.

After an interruption or a lost acknowledgement, keep the directory and run `resume` with the same flags once its checks can pass. It reuses the recorded plan and migration ID. If a copy was interrupted before the backup receipt was published, it can preserve that copy and publish a receipt for a new verified copy. A published receipt fixes `backup_path` for every later retry. The result is `installed` when this invocation commits the markers and `confirmed` when it replays an earlier commit. The reported backup is the return path. Restoring it into a new private destination discards every event recorded after the marker, as described above. [Backup limits and offline review](../human-sources-maintenance/README.md#in-place-identity-markers-on-adopted-stores)

Trusted control may introduce or reactivate any of these capabilities: `human apply` with no caller `actor`, or `human provision --capability read-memberships` (likewise `read-configuration`, `launch-session`, `send-session-message`, `approve-launch`, `approve-egress`, `stop-session`) after the marker. An organization administrator holding `manage_memberships` may keep or remove the control-only ones (`read_memberships`, `read_configuration`, `launch_session`, `send_session_message` and the two registry reads) but never add or reactivate them; `approve_egress` and `approve_launch` are delegable within the organization only by an administrator whose own active membership holds them, to another member or to itself; a right removed from oneself is not reactivated by oneself. `stop_session` is not reserved to the control: an administrator holding `manage_memberships` may also add it, but only when its own active membership holds `stop_session` (the delegation ceiling of every capability). The native session STOP (`POST /api/v1/human/owned/sessions/{session_id}/stop`, [API](../../api.md#arrêt-humain-dune-session-native--human-stop-of-a-native-session)) reads it from a personal context: a session's initiator stops its own session without it, and a holder stops only a session whose grant shares `metadata` with it, in the same tenant and organization. A capability alone opens no view or command: the gateway still revalidates the membership, the OIDC ceiling and each resource permission on every request.

## Authorize named worker registry readers

**Historical.** This example applies to older schemas and their matching binaries.

The separate administration capability `read_worker_registry` requires explicit9→10 migration and trusted membership approval. Follow [named worker registry reads](WORKERS.md) for the local/OIDC procedure, shared audit budgets, restore behavior, data limits and the obligatory personal-attribution gap. No existing broker/resource permission grants this right.
