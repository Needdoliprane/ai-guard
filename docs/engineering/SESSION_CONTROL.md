# Session creation and intervention — required product contract

Approved by the maintainer on 15 November 2026. **Target to implement and qualify; not a statement of availability.** [French version](SESSION_CONTROL.fr.md). This contract extends [identity and SSO](../sso.md), [UI](../ui.md) and the [architecture contract](ARCHITECTURE_CONTRACT.md).

## One coherent user journey

The authenticated dashboard must let a permitted user create an AI session, then send a short instruction to that same session. Local named identity and optional OIDC use the same server-side authorization and attribution rules. Both journeys form one delivery branch and one worktree, with code and EN/FR guides. The single coordinator keeps composition, tests, integration, push and closure; a delegated agent may implement the code and guides ([coordination of 29 November](DECISIONS.md#29-novembre-2026--complément-de-coordination)).

Creation selects an opaque project/source target configured by the trusted control plane, an allowed agent/authentication mode and an initial task. The server resolves and shows the effective provider, subscription/API/internal mode, model, permissions, resources and network coverage. The browser never supplies arbitrary host paths, engine sockets, images, argv, environment or credentials. Subscription selection never silently becomes a paid API call.

Preparation is held: it does not start an agent or consume a start claim. Launch commits the exact accepted prepared intent after current authorization, quota, policy and durable audit checks. Source or configuration changes invalidate the preparation. A lost response is reconciled using the same operation, not a second Submit. Accepted, start issued and runtime-observed running are separate facts.

## Authority and attribution

The authenticated identity determines the tenant. Require explicit, distinct `LaunchSession`, `SendSessionMessage` and `StopSession` permissions and resource ACLs. Content/read/admin visibility, tenant membership and ApproveLaunch do not imply any of them. Revalidate membership, OIDC ceilings, revocation and resource scope immediately before the effect. The server creates the real named session grant through the verified existing grant producer; owner/principal fields from browser JSON are never identity proofs.

Keep initiator, effective broker actor and causality distinct. A normal instruction does not approve an action, extend a lease, change a policy, lift a denial or bypass required review. No shared technical credential exists: `runner` and `viewer` are removed from the product; no human SSO token enters the worker. The browser keeps only its human bearer in memory according to the SSO contract. Existing owned read profiles and closed route/format contracts stay closed; new mutation profiles and provisioning must be explicit, backed up and coordinated with the integrator. V1 installs the store format at creation, without migration ([decision of 28 November](DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1)).

### Stop a session

`StopSession` is granted by default to the session initiator and may be assigned by a tenant administrator. Rust enforces it with the same revalidation as the other capabilities immediately before the effect, and the audit records it. `StopSession` goes through its audit event and is not covered by the access-removal exception: with the audit unavailable, the request returns HTTP 503 `audit_unavailable` without effect, and the fallback is the local emergency stop below ([follow-up of 29 November](DECISIONS.md#29-novembre-2026--gouvernance-des-agents-simplifiée)). Read, content, administration, tenant membership and ApproveLaunch do not imply it. Stopping keeps priority over a queued instruction.

The only exception to named identity is the **local emergency stop** over the broker's private IPC. It is reserved to the broker's OS user when the gateway is unavailable. It records `CancelRequested` in the broker journal with the `trusted_control_local` (`declared`) attribution, reconciled with the central audit when the gateway returns. It only stops: never start, export or approval. [Decision of 29 November](DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)

### Resolve the confirmed Legacy plan

This plan is currently resolved on the Legacy path, which leaves the product ([decision of 29 November](DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)). The capability is rebuilt on the native owned path and tested before its slice is removed; no new code targets this path. The following paragraphs describe the existing path.

On a Legacy SQLite source with session preparation enabled, the broker bound to the confirmation reads the plan through the private control transport at `GET /control/api/v1/control/session-confirmations/{binding_ref}`. The gateway revalidates the broker's workload identity, grant, target revision and the initiator's current launch permission. The response carries the operation and session IDs, the target and profile references, the control namespace, the expected fingerprint of the launch spec with the assigned session ID, and the initiator's deadline.

The response prepares the broker's comparison. Admission resolves the same durable confirmation and revalidates authorization inside the transaction that records the grant, reservation and audit. Older V1 confirmations support replay of the original receipt by the authorized initiator.

The same private route prefix exposes `GET …/{binding_ref}/launch-spec` for the exact LaunchSpec and `POST …/{binding_ref}/initial-decision` with an empty body for the Initial decision. The V2 launch material includes the opaque source identity from the audited target revision. The gateway derives the request from the confirmed launch and retains the receipt under broker identity. For an owned launch, its `project_id` (`target-<launch_target_id>`), `sandbox_id` (the session) and `agent_id` (`<provider>-<session>`) are labels derived from the material, with that provenance: no agent declared them. An initial write returns HTTP 201 and a replay returns HTTP 200. This step also records review and deny decisions.

The named transport has a separate admission request that reserves quota. The Writer pins the exact request and the sealed archive before its first send. STOP and the first transport poll share a generation check. The broker may reconcile the same receipt after a lost response or after STOP. The application flow still needs to call this transport and drive the named execution.

`POST …/{binding_ref}/admission/cancel-reserved` handles cancellation of an untouched reservation under the same broker identity. The request binds the original admission receipt, namespace, worker, attempt and revision to a stable cancellation operation. The broker must first establish that no runtime work has begun. The Store checks the exact reserved predecessor and records cancellation and quota release atomically, including after the initiator’s authority has been revoked. Reconciliation of the same cancellation returns the recorded receipt. The broker’s STOP flow still needs to supply this request.

## A real conversation channel

[Protocol and test design note in French](evidence/2026-11-25/provider-conversation.fr.md).

Create a retained conversation binding during launch, linked to tenant/source, session, broker and incarnation, worker/attempt, runtime instance, input epoch, provider/protocol and expiry. Routing from a declared provider-session log or an arbitrary session UUID is insufficient. Restart, attempt or owner changes never silently retarget a message.

Use documented bidirectional Codex/Claude protocols in a separately resolved conversation mode. Historical batch and TTY sessions remain explicitly unsupported for input unless a genuine retained channel proves otherwise. Do not inject terminal bytes or run a command as a substitute for conversation input. Preserve the four required provider/authentication combinations and qualify each separately.

Keep execution17 network None and the approved [Rust-controlled egress direction](EGRESS_CONTROL.md). A conversation adapter does not enable Bridge, loosen a historical preset or ever fall back to Legacy. Reuse the broker's actual egress/identity/fencing capabilities; unresolved prerequisites remain explicit and do not redefine the target as a permanently disabled form.

## Stopping a native session

`POST /api/v1/human/owned/sessions/{session_id}/stop` with `{"version":1,"operation_id":"<uuid>"}` requests the one STOP of a native session, from a local human's personal context only: an administration context is refused `403 permission_denied` and an OIDC proof is answered `503 identity_unavailable` on the owned gateway, which does not serve OIDC for this route yet. Only two callers may stop it, revalidated in Rust inside the transaction in the session grant's tenant and organization: the grant's owner, who is the initiator, or a holder of `stop_session` with a `metadata` share on that grant. No resource permission named Stop exists. Any other caller, another tenant and an absent session receive the same `404 not_found`, so the route reveals no session.

A session has a single STOP. Its audit event (`control.session_stop.requested`) has an identifier bound to the session and records the caller, the membership, the organization and the basis (`owner` or `stop_session`). A later request, under any operation identifier, returns that committed receipt with `replayed:true` to a caller who is still authorized; the first initiator stays recorded. The STOP closes the launch: its material and its inbox entry are no longer served, so a STOP before start reserves nothing. It also closes the conversation: a later SendSessionMessage answers `409 session_closed` without any event, and a message queued before the STOP is never emitted. The designated broker reads the STOP through the bounded `StopInbox` member of its execution profile and records its own durable cancellation before delivering it to the Full3 guardian.

A gateway STOP is not an access-removal action under the audit exception: its effect channel is its audit event. When that event cannot be appended, the route answers `503 audit_unavailable` and nothing is requested. The documented fallback is then the broker's local emergency STOP: a cancellation over the broker's private IPC, admitted only for the broker's own OS user on an owned profile, attributed `trusted_control_local` (declared) in the job's journal, with the broker's OS user. Reconciling that local STOP with the central audit when the gateway returns is not implemented: the central audit holds no record of it until that slice lands. A STOP read from the StopInbox is recorded with origin `human_stop` and its stop operation; a command repeated under another origin is a conflict.

**Current state:** the gateway STOP, its replay validation, the `StopInbox` member, the broker's poller and the local emergency STOP exist with offline tests. The tests cover a launch never accepted, not the cancellation of an accepted job: that needs the Full3 guardian. Stopping a running worker on a real runtime, a foreign peer refused by the private listener and the reconciliation of a local STOP with the central audit are `NOT_RUN`.

## Durability, bounded work and truthful status

Use stable idempotency keys. Same operation and canonical content returns its retained result only while the caller remains authorized; different content conflicts. Queue state, named attribution and mandatory audit are durable before start or the first message byte. Audit failure means no effect. Preserve tenant isolation, bounded per-session/principal/tenant capacities, retention and deadlines without consuming the reserves needed to stop workers.

Message bodies are protected tenant business data with content ACLs; the audit records metadata and receipts without duplicating the body. Apply existing secret masking before persistence/display, and do not silently change the instruction. If the approved masking policy cannot preserve its meaning safely, reject it with a fixed reason before enqueue. Never expose raw input in URLs, argv, technical logs or errors.

Queued means durably recorded; transmitted means a complete frame was written to the exact owned channel; acknowledged requires an exact correlated official protocol response. None means that the instruction was executed. Show unsupported, rejected, expired, disconnected and delivery unknown distinctly. After possible emission with no reconcilable acknowledgement, retain uncertainty and do not resend automatically. Stop, cancellation, revocation and the original deadline keep priority; a message does not restart the worker or reset its quota/time budget.

## UI and completion evidence

Provide New session and Send instruction in the real authenticated views, driven by Rust capabilities. Keep OVPT editorial direction, both themes, keyboard/focus, responsive layout, explicit destination and provenance. Prevent duplicate activation and late responses from repopulating revoked contexts. Aborting a browser request does not cancel an accepted server operation. Existing read-only users remain read-only.

Deliver the usable Rust/TypeScript implementation, typed APIs, configurations, the storage format installed at creation and aligned EN/FR operator guides. Test real Store/API/broker and controlled stdio behavior, cross-tenant and same-tenant authorization, idempotence, audit exhaustion, lost responses, stop/revocation races, `StopSession`, the local emergency stop and context clearing. Then qualify the actual runtimes and the provider/authentication paths with economical bounded calls. Fixtures and source reviews do not qualify CLI reception, workers, OIDC or production. Track unresolved dependencies and evidence in the existing engineering registers.
