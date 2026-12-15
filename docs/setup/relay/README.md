# Rust worker relay client

[Français](README.fr.md) · [Workload provisioning and relay contract](../workloads/README.md) · [Profile validation](../../engineering/evidence/2026-11-07/relay-control-profile/README.md)

`agentsandbox::relay::client::WorkerRelayClient` calls the existing worker HTTP
relay with a dedicated workload proof. This is a Rust library API, with no relay
CLI, environment-variable discovery or automatic credential provisioning.
The [source](../../../src/relay/client.rs) defines the accepted inputs.

The client does not connect a worker whose runtime network is `none`.
No runtime handoff, private runtime channel or additional network permission is
provided by this library. Keep workers off the control network. The
[runtime handoff direction](../../engineering/RELAY_RUNTIME_HANDOFF.md) is approved
for code and local software tests. The frame protocol and restricted HTTP lane
below are delivered separately; the software tests are not the real A1/A2/B1 recipe.

## Restricted published control access

The ingress accepts only the three worker relay forms under `/control`:
`POST /control/api/v1/relay/messages`, `GET /control/api/v1/relay/messages`,
and `POST /control/api/v1/relay/messages/{message_id}/ack`. The gateway verifies
the worker workload proof before reading the body or reserving one of eight
worker exchanges per authenticated tenant. Runner and broker-presence capacity
remain separate. A worker proof never grants runner routes.

Only inbox accepts query parameters: unique canonical nonnegative `after` and
`limit` from 1 to 32. Omission preserves the handler defaults; no other query,
path alias or free forwarding target is accepted. Successful inbox responses
are bounded to 2 MiB, worker receipts/errors to 16 KiB; historical control
responses retain their 512 KiB bound. Audit, grants, expiry and revocation are
still checked by the normal handlers.

This lane does not give a network-isolated worker access. Select the typed
`RelayClientProfile::ControlIngress` in trusted control to reach these fixed
routes. The origin remains a root origin: do not append `/control` yourself or
place the workload proof inside a worker. `RelayClientProfile::RootOrigin`
preserves direct gateway access. Neither profile connects the runtime channel,
persists a worker/profile binding or supplies its broker owner/outbox. The
`agentsandbox::relay::channel` module supplies bounded closed frames and channel
state validation. See the
[source-specific software proof](../../engineering/evidence/2026-11-07/relay-transport-contracts/README.md).

## Trusted control admission

The runner-only [admission API](../../api.md#admission-du-canal-runtime--runtime-channel-admission) reserves
a channel, consumes a separate one-shot exec claim and records lifecycle facts.
The [closed DTOs](../../../src/relay/admission.rs) bind the expected worker,
attempt, generation, workload binding, original Arm and expiry. The authenticated
runner selects the tenant. Worker, broker-presence and human credentials do not
grant these routes; the workload proof remains in trusted control.

A reservation does not permit exec. Only a fresh, validated ClaimExec response
can issue the internal SDK capability; a replay cannot mint another one.
Expiry or revocation refuses new authority while safe cleanup remains available.
An unknown claimed channel stays retained until sufficient terminal evidence;
local EOF or CLI exit does not release worker quota. The journal currently
bounds admission to 100 active endpoints and 4096 facts per tenant; exhaustion
refuses admission and never purges evidence automatically. Retention and
compaction remain open engineering work; preserve evidence and follow the limits in the
[admission contract](../../engineering/RELAY_ADMISSION.md).

### Reconcile an uncertain control operation

Trusted control can call the internal SDK
`reconcile_relay_channel(&RelayChannelReconcileV1)` to read historical channel
facts. It uses `POST /control/api/v1/relay/channels/{channel_id}/reconcile` with
the exact retained admission and, when present, the exact pending claim or
transition. The pending includes its original operation UUID, type, canonical
content/hash and expected revision. This request compares identities; it does
not apply a mutation. The path UUID must be canonical, non-nil and equal to the
admission channel. No query or unversioned alias is accepted.

The SDK takes no tenant argument. It obtains tenant, namespace and runner role
from the authenticated supervision identity and verifies the response against
the retained admission. The server resolves the tenant from the runner
credential and checks the namespace inside the verified transaction, including
when no admission is found. Historical lookup remains available after worker
termination, workload expiry/revocation or inactive namespace admission. The
runner must still be authenticated and authorized; an inactive admission mode
does not bypass revoked authentication. Worker, viewer, broker-presence and human
credentials gain no access.

A successful HTTP 200 response is a `RelayChannelReconciliationV1` containing
`version`, authenticated `tenant_id`, `control_namespace_uuid`,
`admission_input_hash`, `audit_seq`, `audit_hash` and a closed `outcome`.
The request pending uses `kind:claim|transition` with `request`; outcomes and
pending resolutions use `kind`. For an exact admission, `historical` contains
the current historical snapshot and `admission_receipt`, separately from the
exact pending and its resolution:

| Pending result | Meaning and next action |
|---|---|
| `recorded` | The exact type, operation UUID and content are recorded; retain its real receipt. |
| `inapplicable_cas` | The exact pending is absent and the same verified channel snapshot has a revision strictly above its expected revision. Its old CAS can no longer commit. Persist this deterministic resolution before replacing the intention. |
| `inapplicable_state` | The exact pending is absent, its CAS revision equals the snapshot revision, and the shared mutation rules forbid it in that state. Every state change advances the revision, so this exact intention can never apply. Persist this resolution before replacing it. |
| `unresolved` | No receipt or deterministic proof of inapplicability is available. Preserve the intention and its resources. |

For example, an old `CloseExactWorkerTerminal` with expected revision 1 against
`Reserved`/revision 1 is `inapplicable_state`, even with exact worker terminal
evidence. Close is forbidden while Reserved; reaching a compatible state would
advance the revision and invalidate that old CAS. This lookup first checks the
exact receipt and never invents a refusal receipt or replaces the intention.

A recorded operation UUID with different type or content is a conflict. An
absent admission ordinarily yields `admission_unresolved`: absence at the
observed snapshot leaves the owner `Unknown` and does not prove that an earlier
Reserve cannot still commit.

The stronger `admission_never_recorded_exact_terminal` outcome requires absence
of the exact admission and conflicting channel/operation facts, plus the exact
durable terminal of the same worker, attempt, session, inspection and StartedAt,
all verified in the same serialized transaction. It carries
`admission_operation_id`, `channel_id`, `epoch`, `endpoint`, `worker_revision`
and `terminal_observation_receipt`: the real `MutationReceiptV1` for the terminal
observation. It creates no channel receipt. A later Reserve cannot pass its
Running requirement, and Observe cannot revive a terminal worker. Incomplete or
mismatched terminal evidence yields `admission_unresolved` instead. This outcome
establishes no local process join or transport closure.

A 404, unsupported route, lost response, authentication refusal, audit error or
invalid response supplies no closure evidence. Preserve the original operation
and recover its cause without selecting another identity or replaying Reserve
or Claim as a lookup.

The response binds these facts to the real audit head sequence/hash from the
same checked transaction. This head is a snapshot marker, not a new mutation
receipt or signature. This narrow technical metadata read follows
`worker_operation`: it reconstructs existing facts without adding a channel
fact, claim or access receipt. This read regime does not apply to human reads or
the inbox. Request and response bodies are bounded
to 16 KiB. The port never constructs an exec capability, opens a transport,
renews a deadline, frees quota or proves that local tasks have joined. Existing
active admission, claim and dispatch checks remain in force. Local journals
must retain the original intention and persist its exact receipt or admissible
resolution before preparing a replacement; this lookup does not migrate them.

The broker/runtime connection is a separate integration step. There is no new
relay CLI or automatically enabled exec channel. See the
[source-specific validation](../../engineering/evidence/2026-11-07/relay-admission/README.md)
for what has been exercised and what remains open.

## Supply an authorized context

The caller supplies one approved gateway origin, the exclusive worker workload
proof and an expected `RelayEndpointV1` (`worker_id`, `attempt_id`,
`generation:1`). Canonical UUIDs are required. The expected endpoint checks inbox
responses; it neither selects a tenant nor asserts a source identity. The gateway
authenticates the proof and rechecks current authority on every operation.

Provision bindings and directed grants from trusted control using the existing
[workload guide](../workloads/README.md#authorize-directed-messages). A grant
authorizes one source → destination + channel; reverse traffic needs its own
grant. Both endpoints need valid bindings and the required supervised state.
Human/SSO, runner, broker and AI-provider credentials are separate. A runner
proof does not become a worker proof through this constructor.

Pass only the necessary workload credential through the approved private
handoff. Do not embed it in code, argv, messages, URLs, logs, examples or a full
environment file. The client accepts a caller-supplied string of 32–512 ASCII
bytes without whitespace/control characters; it does not read credential files
or caches. It has no `Debug` implementation, and its closed errors retain no
remote text, URL, body or credential chain. This does not protect a caller that
prints its own inputs.

`new(origin, workload_credential, expected_endpoint)` uses normal TLS roots.
It selects `RootOrigin`, as does the existing `with_ca_file` constructor.
Use `with_profile(origin, workload_credential, expected_endpoint, profile)`
for explicit selection. The profile is a closed enum, with no free prefix or
automatic fallback. When integrated into runtime control, the owner must retain
the selected profile with the authorized binding; this library does not do so.
The origin is limited to 2048 bytes, with no user information, non-root path,
query, fragment, percent escape or backslash. HTTPS is supported; plain HTTP is
accepted only on a literal loopback IP, never `localhost` or a private LAN
address. The origin must not contain the workload credential. Redirects,
environment proxies and automatic retries are disabled.

For explicitly approved private roots, use
`with_ca_file(origin, workload_credential, expected_endpoint, ca_file)` with
HTTPS. The existing trusted projected-file reader loads at most 64 KiB and eight
public certificates. The immutable snapshot replaces built-in roots for this
client only; a changed file does not reload it. Chain/name verification stays
enabled. No CA private key, system trust installation, HTTP fallback or client
certificate/mTLS configuration is provided. See the
[PKI entry point](../../engineering/INFRASTRUCTURE_PKI.md) before a real remote
operation. This lot has no new real HTTPS/private-CA client qualification.
To combine explicit profile and private roots, use
`with_profile_and_ca_file(origin, workload_credential, expected_endpoint, profile, ca_file)`.
Select the approved route and trust before construction; do not retry with a
different profile after an uncertain mutation.

## Use retained requests

This integration fragment receives all authority and the already-retained
request from its caller. It does not obtain a credential or prepare a runtime:

```rust
use agentsandbox::relay::{
    RelayEndpointV1, RelayReceiptV1, RelaySendV1,
    client::{RelayClientError, RelayClientProfile, WorkerRelayClient},
};

async fn send_prepared(
    approved_origin: &str,
    workload_credential: &str,
    expected_endpoint: RelayEndpointV1,
    prepared_send: &RelaySendV1,
) -> Result<RelayReceiptV1, RelayClientError> {
    let client = WorkerRelayClient::with_profile(
        approved_origin, workload_credential, expected_endpoint,
        RelayClientProfile::ControlIngress,
    )?;
    client.send(prepared_send).await
}
```

| Method | Existing worker route and behavior |
|---|---|
| `send(&RelaySendV1)` | `POST /api/v1/relay/messages`; version 1, retained operation UUID, authorized grant UUID, TTL and nonempty body. Returns the correlated receipt, with 201 for a new send or 200 for an exact replay. The send operation ID also identifies its message. |
| `send_with_refusal(&RelaySendV1)` | The same request, route and checks as `send`. Its failure is a `RelaySendFailureV1`: `error` is the value `send` returns, and `refusal` is what a [typed relay refusal](#read-a-refused-send) said, when the response was one. |
| `inbox(after: Option<i64>, limit: u32)` | `GET /api/v1/relay/messages`; nonnegative cursor and limit 1–32. Returns one checked page; an error never becomes an empty inbox. The caller retains/advances its cursor explicitly. |
| `ack(&RelayAckV1)` | `POST /api/v1/relay/messages/{message_id}/ack`; the retained ACK has its own operation UUID and the received message UUID. Returns a correlated 200 receipt. An ACK is acknowledgement, not execution or an observed effect. |

The table shows `RootOrigin`. `ControlIngress` adds the fixed `/control` prefix
to each of these three routes, including the inbox query and ACK. It changes no
credential, role, endpoint, DTO, TLS policy, timeout or outcome semantics.

There are no grant, revoke, prune, runner, arbitrary-URL or tenant-selector
methods. Inbox content is business data, not an instruction to execute. The
client neither automatically acknowledges nor executes it. A receipt is
correlated and structurally checked; the client does not independently verify
the complete audit chain from its hash.

Retain the exact request and operation ID durably **before** calling `send` or
`ack`. The library supplies no journal, new operation ID, automatic retry or
reconciliation daemon. If `error.outcome_unknown()` is true (`Transport`,
`Protocol` or `Unavailable`), a mutation may already be committed. Preserve its
request, then explicitly retry only that same operation and content after the
cause is resolved. A replay must still pass current binding, endpoint and grant
checks; expiry/revocation can therefore block it. Do not replace an uncertain
request with a new ID or treat a false `outcome_unknown()` as rollback evidence.

## Bounds, errors and audit

| Boundary | Limit |
|---|---|
| Connection / response read / total exchange | 3 s / 5 s / 12 s |
| Nonempty body before JSON escaping / encoded request | 65536 bytes / 262144 bytes |
| Message TTL | 1–3600 s, also capped by the grant on the server |
| Receipt / encoded inbox response | 16384 bytes / 2 MiB |
| Checked response headers | At most 64 fields and 32768 bytes of names+values |
| JSON decoding | Unique keys recursively, depth bound 64, closed complete V1 shape; `next_after` must be present, including explicit `null` |

The server still applies durable per-grant rate limits, retained-content
limits per tenant, per sender and per directed grant
([retention budgets](RETENTION.md)), and mandatory audit budgets described in the
[relay contract](../workloads/README.md#authorize-directed-messages). These are
not reset by a client reconnect. Inbox pages that deliver content are audited
before delivery; an empty page writes no audit fact. Audit failure blocks the operation. A page is not
a complete tenant inventory or a stable snapshot across pages.

The client rejects its known workload credential anywhere in the send/ACK DTO
and in the final built URL before transport, including fixed profile paths and
queries. A local final-URL refusal is opaque `InvalidRequest`; it does not
establish the outcome of an earlier attempt. It also checks decoded
structured-body strings/keys and responses. A JSON body parseable by the normal
decoder but rejected by the strict decoder—for example duplicate keys or nesting
past 64—is refused **even without a secret**. Ordinary non-JSON text remains
accepted. This literal/structured check is not general secret detection or
perfect DLP; do not send credentials or sensitive tokens through business data.

`InvalidConfiguration` concerns the local origin/proof/endpoint/trust.
`InvalidRequest` can be a local refusal or HTTP 400/413. `Authentication` and
`Forbidden` require the operator to correct worker authority; they never trigger
another role or credential. `NotFound` and `Conflict` require preserving and
checking resource/request identity. `Capacity` covers HTTP 429, including audit
budgets; contact the operator rather than rotating a proof to reset a budget,
unless a [typed relay refusal](#read-a-refused-send) says that a retry can pass.
`Unavailable`, `Transport` and `Protocol` leave mutation outcome unresolved.
No error text includes the remote diagnostic body. The
[workload diagnostics](../workloads/README.md#diagnose-stop-and-preserve-state)
retain the server-side distinctions.

### Read a refused send

A send beyond a retained share or beyond the rate of its grant is answered
with a typed HTTP 429 ([retention budgets](RETENTION.md#refusals)). `send`
reports it as `Capacity`, like any other 429. `send_with_refusal` reports the
same `error` and adds a `RelaySendRefusalV1` in `refusal`:

| Field | Content |
|---|---|
| `scope` | `Tenant`, `Sender` or `Grant` (`RelayRefusalScopeV1`) |
| `retry_action` | `RetryAfterRelease`, `RetryAfterWindow` or `ContactOperator` (`RelayRetryActionV1`) |
| `own` | For a sender or grant share only: `dimension`, `limit`, `retained`, `requested_bytes` and `next_release_at`, all about the refused sender itself. `None` for a tenant or rate refusal. |

```rust
use agentsandbox::relay::{
    RelayReceiptV1, RelayRetryActionV1, RelaySendFailureV1, RelaySendV1,
    client::WorkerRelayClient,
};

/// `Ok(None)`: keep the retained request and retry that same operation later.
async fn send_or_keep(
    client: &WorkerRelayClient,
    prepared_send: &RelaySendV1,
) -> Result<Option<RelayReceiptV1>, RelaySendFailureV1> {
    match client.send_with_refusal(prepared_send).await {
        Ok(receipt) => Ok(Some(receipt)),
        Err(failure) => match failure.refusal.as_ref().map(|refusal| refusal.retry_action) {
            Some(RelayRetryActionV1::RetryAfterRelease | RelayRetryActionV1::RetryAfterWindow) => {
                Ok(None)
            }
            // `ContactOperator`, or a failure the relay did not type.
            _ => Err(failure),
        },
    }
}
```

- `refusal` is `None` for every failure that is not a published relay refusal:
  an audit budget, the I/O admission gate, any other status. Nothing is
  inferred from such a response.
- The client reads only the closed fields above. It never returns the remote
  message text, and it does not accept a tenant or rate refusal that came with
  figures: those would describe other senders.
- The library still performs no retry. A refused send was not stored: keep the
  exact request and retry that same operation, as described in the
  [retention guide](RETENTION.md#refusals).
- A V1 stdio send still returns plain `capacity`. The explicit send-only V2
  envelope below can carry the same closed refusal through a compatible helper
  and control. This new software wire is source-only until its named QA runs.

### Opt in to send refusal details on stdio

Keep the validated V1 hello/ready, helper version, discovery, channel, epoch and
resolved limits. For an individual send, set only the **outer request version**
to `2`; `RequestPayloadV1::Send(prepared_send.clone())` keeps the exact retained
V1 payload and operation UUID. The existing Rust `RequestV1`/`FrameV1` types
represent this explicit exchange extension. Generate a fresh correlation for
each explicit exchange; it does not replace the business operation UUID.

The response must have that same version/channel/epoch/correlation/operation.
Only a V2 send error `capacity` may add `refusal`, with exactly `scope`,
`retry_action` and `own`. Own capacity figures are required for sender/grant
capacity, and explicit `null` for tenant/grant-rate. Unknown/duplicate/missing
fields, invalid scope/action combinations and noncanonical deadlines are
refused. Remote free text is discarded. A generic audit/I/O/other capacity
refusal stays `capacity` without inferred details. See the documentary
[V2 exchange schema](SEND-REFUSAL.schema.json); Rust retains the byte, identity,
receipt and frame checks that JSON Schema alone cannot establish.

| Application envelope | Helper/control | Result |
|---|---|---|
| V1 send | Old or new | Existing strict response, no added refusal field |
| V2 send | Both support this extension | Correlated V2 response, closed detail only when published |
| V2 send | Either peer predates this extension | Incompatible protocol, no automatic fallback or second dispatch |
| V2 inbox/ACK/hello/ready/close/discovery | New | Refused; those contracts stay V1 |

An old helper has only the fixed diagnostic `relay_helper:protocol`, not a
retroactive `unsupported_version` code. A connection failure is not a receipt
or proof of rollback: after forwarding, preserve any uncertain outcome and
reconcile the exact retained operation. A later capacity refusal cannot erase
a prior unknown dispatch. This extension adds no retry, pruning, secret
rotation, worker authority, runtime transport or application CLI option.

Wire V1 remains compatible. Rust consumers upgrading the library must handle
the new `ResponseResultV1::SendRefusal` variant in any exhaustive match;
`ErrorCodeV1` and its existing meanings are unchanged.

The [profile evidence](../../engineering/evidence/2026-11-07/relay-control-profile/README.md)
records six new profile tests and thirteen existing client tests passing on
their frozen source, with real HTTP/SQLite and synthetic supervised-worker
records. The [earlier proof](../../engineering/evidence/2026-11-07/relay-client/README.md)
retains its own source and results. Actual runtime handoff, Docker/Podman/
Kubernetes workers, multi-host transport, provider execution and the 100-worker
target remain unqualified by these tests.
