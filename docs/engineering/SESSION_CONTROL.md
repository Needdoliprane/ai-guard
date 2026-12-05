# Session creation and intervention — required product contract

Approved by the maintainer on 15 November 2026. **Target to implement and qualify; not a statement of availability.** [French version](SESSION_CONTROL.fr.md). This contract extends [identity and SSO](../sso.md), [UI](../ui.md) and the [architecture contract](ARCHITECTURE_CONTRACT.md).

## One coherent user journey

The authenticated dashboard must let a permitted user create an AI session, then send a short instruction to that same session. Local named identity and optional OIDC use the same server-side authorization and attribution rules. Both journeys form one delivery branch and one worktree, with code and EN/FR guides. The single coordinator keeps composition, tests, integration, push and closure; a delegated agent may implement the code and guides ([coordination of 29 November](DECISIONS.md#29-novembre-2026--complément-de-coordination)).

Creation selects an opaque project/source target configured by the trusted control plane, an allowed agent/authentication mode and an initial task. The server resolves and shows the effective provider, subscription/API/internal mode, model, permissions, resources and network coverage. The browser never supplies arbitrary host paths, engine sockets, images, argv, environment or credentials. Subscription selection never silently becomes a paid API call.

Preparation is held: it does not start an agent or consume a start claim. Launch commits the exact accepted prepared intent after current authorization, quota, policy and durable audit checks. Source or configuration changes invalidate the preparation. A lost response is reconciled using the same operation, not a second Submit. Accepted, start issued and runtime-observed running are separate facts.

## Authority and attribution

The authenticated identity determines the tenant. Require distinct `LaunchSession` and `SendSessionMessage` capabilities with their resource ACLs. Stopping follows the ownership or delegation rule below. Content/read/admin visibility, tenant membership and ApproveLaunch do not imply any of them. Revalidate membership, OIDC ceilings, revocation and resource scope immediately before the effect. The server creates the real named session grant through the verified existing grant producer; owner/principal fields from browser JSON are never identity proofs.

Keep initiator, effective broker actor and causality distinct. A normal instruction does not approve an action, extend a lease, change a policy, lift a denial or bypass required review. On owned routes, the human presents a named proof and the broker uses its own enrolled credential. Human and broker credentials stay in the control plane. Historical `runner` and `viewer` access belongs to the Legacy route families. The browser keeps only its human bearer in memory according to the SSO contract. Existing owned read profiles and closed route/format contracts stay closed; new mutation profiles and provisioning must be explicit, backed up and coordinated with the integrator. V1 installs the store format at creation, without migration ([decision of 28 November](DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1)).

### Stop a session

The session grant authorizes its owner to stop the worker. To delegate stopping, the tenant administrator assigns the `stop_session` capability and grants metadata access on the session. The Store revalidates that authority when recording the STOP. Authentication and the STOP write have reserved capacity when human sends or broker conversation traffic saturate. [Governance decision of 29 November](DECISIONS.md#29-novembre-2026--gouvernance-des-agents-simplifiée)

The **local emergency stop** uses the broker’s private IPC. When the gateway is unavailable, the broker’s OS user can request a local stop. The broker records `CancelRequested` and the declared `trusted_control_local` origin in its job journal. Central reconciliation of this origin remains a separate requirement from Full3 terminal settlement. [Decision of 29 November](DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)

### Resolve the confirmed Legacy plan

This plan is currently resolved on the Legacy path, which leaves the product ([decision of 29 November](DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)). The capability is rebuilt on the native owned path and tested before its slice is removed; no new code targets this path. The following paragraphs describe the existing path.

On a Legacy SQLite source with session preparation enabled, the broker bound to the confirmation reads the plan through the private control transport at `GET /control/api/v1/control/session-confirmations/{binding_ref}`. The gateway revalidates the broker's workload identity, grant, target revision and the initiator's current launch permission. The response carries the operation and session IDs, the target and profile references, the control namespace, the expected fingerprint of the launch spec with the assigned session ID, and the initiator's deadline.

The response prepares the broker's comparison. Admission resolves the same durable confirmation and revalidates authorization inside the transaction that records the grant, reservation and audit. Older V1 confirmations support replay of the original receipt by the authorized initiator.

The same private route prefix exposes `GET …/{binding_ref}/launch-spec` for the exact LaunchSpec and `POST …/{binding_ref}/initial-decision` with an empty body for the Initial decision. The V2 launch material includes the opaque source identity from the audited target revision. The gateway derives the request from the confirmed launch and retains the receipt under broker identity. For an owned launch, its `project_id` (`target-<launch_target_id>`), `sandbox_id` (the session) and `agent_id` (`<provider>-<session>`) are labels derived from the material, with that provenance: no agent declared them. An initial write returns HTTP 201 and a replay returns HTTP 200. This step also records review and deny decisions.

The named transport has a separate admission request that reserves quota. The Writer pins the exact request and the sealed archive before its first send. STOP and the first transport poll share a generation check. The broker may reconcile the same receipt after a lost response or after STOP. The current owned profile has its own authenticated launch material read and reservation.

`POST …/{binding_ref}/admission/cancel-reserved` handles cancellation of an untouched reservation under the same broker identity. The request binds the original admission receipt, namespace, worker, attempt and revision to a stable cancellation operation. The broker must first establish that no runtime work has begun. The Store checks the exact reserved predecessor and records cancellation and quota release atomically, including after the initiator’s authority has been revoked. Reconciliation of the same cancellation returns the recorded receipt. This route belongs to the Legacy transport. The current owned mechanism is described under stopping a native session.

## A real conversation channel

[Protocol and test design note in French](evidence/2026-11-25/provider-conversation.fr.md).

Create a retained conversation binding during launch, linked to tenant/source, session, broker and incarnation, worker/attempt, runtime instance, input epoch, provider/protocol and expiry. Routing from a declared provider-session log or an arbitrary session UUID is insufficient. Restart, attempt or owner changes never silently retarget a message.

Use documented bidirectional Codex/Claude protocols in a separately resolved conversation mode. Historical batch and TTY sessions remain explicitly unsupported for input unless a genuine retained channel proves otherwise. Do not inject terminal bytes or run a command as a substitute for conversation input. Preserve the four required provider/authentication combinations and qualify each separately.

Keep execution17 network None and the approved [Rust-controlled egress direction](EGRESS_CONTROL.md). A conversation adapter does not enable Bridge, loosen a historical preset or ever fall back to Legacy. Reuse the broker's actual egress/identity/fencing capabilities; unresolved prerequisites remain explicit and do not redefine the target as a permanently disabled form.

### Owned broker conversation profile

Choose a specific target revision in the personal catalogue. Preparing and confirming a conversation pins the `broker_execution_owned_v2` profile, protocol and client revision. Batch targets use v1 when no conversation is selected. The gateway checks the designated broker's recent authenticated inbox poll, incarnation, enrollment and current heartbeat. A gateway restart requires a fresh offer. An incompatible selection returns `409 conversation_incompatible`. A missing offer, or one that expires before launch, returns `409 conversation_unavailable`. Operators can read the catalogue again when the broker returns.

The qualification profile uses `deterministic_peer_v1` revision `1` on Docker with networking disabled. The test image contains the peer at the path committed in the template. Selecting the Codex or Claude codec for a live provider session requires its own compatibility evidence. [Protocol peer](../../tests/support/conversation_peer.rs)

The new gateway opens existing SQLite 15 and 16 databases. Provisioning the first v2 target adds nine conversation indexes and their audit marker in one transaction. The format number stays the same. To allow an operator to roll back to the old executable, take and verify a backup before enabling v2. The old validator requires its original catalogue. Restoring that backup returns to its cutoff, so retain any later v2 history separately.

The four private operations use `POST` under `/api/v1/owned/brokers/workers/{worker_id}/`. The broker proof determines the tenant and admissible incarnation. The browser reads receipts through the named human API.

| Operation | Evidence and response |
|---|---|
| `conversation-open` | The broker validates the process handshake and sends its SHA-256 digest. The Store binds the session, launch, worker, attempt, runtime instance, selection and epoch. |
| `conversation-reserve` | The Store revalidates rights, attempt, expiry, STOP and audit availability. The first reservation for a message commits its intent and hands the text to that link. A replay returns only its receipt. |
| `conversation-observe` | The observation identifier pins the message, intent, link, epoch and evidence type. The Store verifies the predecessor. An identical replay returns its receipt. Different evidence under the same identifier returns `409 owned_execution_operation_conflict`. |
| `conversation-state` | A read returns the identifiers of the in-flight or queued message and the latest durable observation, with its audit reference, if present. Closing records the reason on that epoch. A late acknowledgement remains correlated with the attempt and epoch that issued the message. |

The durable emission intent orders delivery against a concurrent STOP. A STOP committed first blocks reservation. After commitment, the broker interrupts writes it can still prevent and journals the attempt locally before the first byte. A complete frame, a correlated acknowledgement and the outcome of that turn each require evidence. After a disconnect, delivery remains uncertain until an observation can be reconciled with the same attempt and epoch. The user explicitly decides whether to send another instruction. A new worker attempt receives a new epoch and can consume only messages created for it. Limits are 8,192 bytes per instruction, 32 pending per session, 128 per principal and 64 KiB per response frame. [Rust contract for the four operations](../../src/control/owned_conversation.rs)

## Stopping a native session

A human requests STOP in a personal context with `POST /api/v1/human/owned/sessions/{session_id}/stop` and `{"version":1,"operation_id":"<uuid>"}`. The owned gateway accepts a local named identity or a currently admitted OIDC session. It revalidates the OIDC session and context before commit, including when reading an existing receipt. After OIDC logout, replaying the STOP with the same bearer returns `401 credential_invalid`.

The Store decides in the session grant’s tenant and organization. The grant authorizes its owner. Another human needs the `stop_session` capability and a `metadata` share on that grant. An administration context receives `403 permission_denied`. A personal request without resource access, an absent session and another tenant’s session all receive `404 not_found`.

A session has a single STOP. Its audit event (`control.session_stop.requested`) has an identifier bound to the session and records the caller, the membership, the organization and the basis (`owner` or `stop_session`). A later request, under any operation identifier, returns that committed receipt with `replayed:true` to a caller who is still authorized; the first initiator stays recorded. STOP removes the launch from the inbox and closes access to its material. It blocks every new reservation. A previously reserved worker follows its cancellation and settlement path. A new instruction returns `409 session_closed`. An exact replay of an already queued instruction can retrieve its receipt while its author remains authorized. STOP prevents any new emission intent. An intent committed earlier retains its timeline, including an acknowledgement received after closure. The designated broker reads the STOP through the bounded `StopInbox` member of its execution profile and records its own durable cancellation before delivering it to the Full3 guardian. A broker in recovery-only mode reads no presence state and opens no owned channel, so it does not consume a human STOP: the STOP stays in the StopInbox and is consumed once the broker leaves recovery. During recovery, the local emergency STOP is the way to stop a job.

A gateway STOP is not an access-removal action under the audit exception: its effect channel is its audit event. When that event cannot be appended, the route answers `503 audit_unavailable` and nothing is requested. The documented fallback is then the broker's local emergency STOP: a cancellation over the broker's private IPC, admitted only for the broker's own OS user on an owned profile, attributed `trusted_control_local` (declared) in the job's journal, with the broker's OS user. Reconciling that local STOP with the central audit when the gateway returns is not implemented: the central audit holds no record of it until that slice lands. A STOP read from the StopInbox is recorded with origin `human_stop` and its stop operation; a command repeated under another origin is a conflict.

**Full3 stop and settlement.** The gateway records the personal STOP and the broker reads it from its stop inbox. After a durable local cancellation of an owned job, the observation path revalidates the guardian, profile authority, writer, attempt, and original arm and start acknowledgements. The terminal reader matches its observations to the original runtime instance. The central acknowledgement precedes publication and retirement. Settlement records the non-billable allocation and releases quota. Divergence keeps the job in reconciliation with quota held. The global admission fence still governs every new start. A local emergency STOP which did not pass through the gateway retains the central reconciliation limitation described above.

## Durability, bounded work and truthful status

Use stable idempotency keys. Same operation and canonical content returns its retained result only while the caller remains authorized; different content conflicts. Queue state, named attribution and mandatory audit are durable before start or the first message byte. Audit failure means no effect. Preserve tenant isolation, bounded per-session/principal/tenant capacities, retention and deadlines without consuming the reserves needed to stop workers.

Message bodies are protected tenant business data with content ACLs; the audit records metadata and receipts without duplicating the body. Apply existing secret masking before persistence/display, and do not silently change the instruction. If the approved masking policy cannot preserve its meaning safely, reject it with a fixed reason before enqueue. Never expose raw input in URLs, argv, technical logs or errors.

Queued means durably recorded; transmitted means a complete frame was written to the exact owned channel; acknowledged requires an exact correlated official protocol response. None means that the instruction was executed. Show unsupported, rejected, expired, disconnected and delivery unknown distinctly. After possible emission with no reconcilable acknowledgement, retain uncertainty and do not resend automatically. Stop, cancellation, revocation and the original deadline keep priority; a message does not restart the worker or reset its quota/time budget.

## UI and completion evidence

Provide New session and Send instruction in the real authenticated views, driven by Rust capabilities. Keep OVPT editorial direction, both themes, keyboard/focus, responsive layout, explicit destination and provenance. Prevent duplicate activation and late responses from repopulating revoked contexts. Aborting a browser request does not cancel an accepted server operation. Existing read-only users remain read-only.

Deliver the usable Rust/TypeScript implementation, typed APIs, configurations, the storage format installed at creation and aligned EN/FR operator guides. Test real Store/API/broker and controlled stdio behavior, cross-tenant and same-tenant authorization, idempotence, audit exhaustion, lost responses, stop/revocation races, `StopSession`, the local emergency stop and context clearing. Then qualify the actual runtimes and the provider/authentication paths with economical bounded calls. Fixtures and source reviews do not qualify CLI reception, workers, OIDC or production. Track unresolved dependencies and evidence in the existing engineering registers.
