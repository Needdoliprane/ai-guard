# Audit retention

[English](README.md) · [Français](README.fr.md) · [Setup index](../README.md)

This guide describes the offline maintenance command `agentsandbox audit-retention`. It archives a closed prefix of a tenant audit chain into a **new** private directory, verifies that archive, then reclaims capacity in the live store **without breaking the chain**: the live store and its archives verify together, end to end. The exact files are specified in the [format reference](FORMATS.md). This guide is a contract; the implementation status and its evidence are tracked in [engineering](../../engineering/CURRENT_STATE.md).

## Which deployments this guide covers

| Deployment | What this guide delivers | Executed evidence |
|---|---|---|
| Native V1 SQLite tenant Store at format 15, created fresh and opened through its owned sources, on host paths of the control account | `plan`, `apply`, `verify` and `export` with the [owned-source options](#native-v1-tenant-store). Retention is built into format 15 from the Store's creation (the historical `install` subcommand is removed in V1) | Software tests only (see engineering); not a runtime qualification |
| Native SQLite Store at format 16 | `audit-backup create`, `audit-backup verify` and `audit-retention plan` on a preconfigured owned Store. The standard installer creates format 15. | Verified backup with historical and new Guard receipts. The `store16_audit_backup_creates_verifies_and_detects_tampering` test also checks the backup. On a Store containing only recent events, `plan` returned exit status `2`, `nothing_to_reclaim` and `eligible_through_seq=0`. |
| SQLite store at format 13 (`--data`) | Every command below, on the historical path. V1 creates no format 13 store; this path leaves with the Legacy removal | Software tests on macOS ARM64 only (see engineering) |
| SQLite store at format 14 | **Not served**: format 14 leaves the product | `NOT_APPLICABLE` |
| MySQL tenant store (password or password + mTLS) | **Not served yet**: parity is a separate open lot | `NOT_RUN` |
| Compose installation whose store lives in the `audit_data` volume | A host CLI cannot open that volume; a one-shot container procedure is not provided yet | `NOT_RUN` |

Nothing here runs as a service, contacts a network, or deletes an archive.

## Why retention is needed

A tenant store accepts at most `--max-events` events (default 100,000; at most 1,000,000) and `--audit-max-bytes` of event payloads (default 256 MiB; a SQLite store may select up to 2 GiB, at the cost of a longer opening, since every opening verifies the whole Store, about 14 s per tenant at 2 GiB in a local release measurement, and of the [epoch limit after an external change](../local/README.md#store-size-opening-time-and-the-owned-epoch); MySQL stays at 256 MiB). When the budget is spent, every append is refused: launches and control events stop until an operator acts. Retention is that action. It removes old **leaf** events from the live store after archiving them; nothing is ever lost silently.

## What is reclaimed, and what always stays

| Event class | Examples | Reclaimed? |
|---|---|---|
| `ordinary` | collector and runner facts: `command.*`, `runtime.*`, `workspace.*`, `observer.coverage`, `agent.*`, `file.*`, provider output | Yes, when the policy lists `ordinary` |
| `human_read` | the audit of each human read: `control.identity.access`, `control.identity.brokers.access`, `control.identity.workers.access` | Yes, when the policy lists `human_read` |
| `workload_read` | the receipt of each worker relay read: `control.relay.read` | Yes, when the policy lists `workload_read` |
| Structural | every `control.*` event other than the four above, `security.decision`, `worker.*`, `usage.allocation`, broker retirement facts, relay channel facts | **Never**: projections reference them and the store replays them at every start |

Within a reclaimed range the live store also keeps:

- the **boundary**: the last event of each segment, so the live chain continues from a known hash;
- the **first sighting** of each session, agent, sandbox and project: the event that an identity grant needs to prove that the resource exists;
- every **signed checkpoint position** of the checkpoint directories passed with `--checkpoint-dir`, so that [signed checkpoints](../audit-signatures/README.md) keep comparing the store with each signed position.

The live store also keeps **egress decisions, observations, and grants** so the broker can retrieve the original receipts. New plans record these positions in `kept_positions`. Choose a shorter segment if the combined retained positions exceed the 4,096-position limit.

Worker lifecycle events are structural. In stores measured during development they were most of the payload bytes. Reclaiming the events of closed workers is a separate lot that is still open: until it is delivered, retention postpones capacity exhaustion but does not remove the growth caused by worker lifecycles.

## What the live store records

- **The capability marker** `control.audit_retention.genesis`. A native V1 Store records it, with the ledger table, in its creation transaction. A format 13 store receives it once from `install`.
- **One `control.audit_retention.applied` event per segment**, in the hash chain itself. It names the archive (`archive_id`, SHA-256 of its manifest and events), the range, the boundary hash, the reclaimed counts and bytes by class, and the previous segment. Signed checkpoints taken afterwards therefore sign the retention record too.
- **The ledger table** `audit_retention_segments`, checked against those events at every start.
- **A snapshot** of the legacy dashboard views (agents, sandboxes, overview counters) at each boundary, so these views keep showing the complete history.

The store format number does not change. A binary that predates retention refuses a store that carries it.

## Policy

There is no implicit policy. Create a private file (`0600`, at most 16 KiB):

```json
{"version":1,"min_age_seconds":2592000,"keep_recent_events":10000,"max_segment_events":250000,"classes":["ordinary","human_read"]}
```

| Field | Meaning | Bounds |
|---|---|---|
| `min_age_seconds` | Only events whose highest preceding receive time is at least this old | 86,400 (24 hours) or more |
| `keep_recent_events` | Events closest to the head that are never part of a segment | 1 to 1,000,000 |
| `max_segment_events` | Largest segment, in archived events | 1 to 1,000,000 |
| `classes` | `ordinary`, `human_read`, `workload_read`: any non-empty subset, in that order | at least one |

The 24-hour floor exists because a reclaimed event identifier is no longer in the live store: a producer that retried it later would not be recognised as a duplicate. After retention, the store refuses any ordinary event declared at or before the archived horizon (`event_predates_archive`), and `verify` reports a reused identifier (`duplicate_event_id`).

## Native V1 tenant Store

A native Store is selected by `--tenant-id` among the owned sources of the installation, named by the same private files as the gateway. `--data` and these options are exclusive.

```sh
OWNED=(--human-sources-manifest "$MANIFEST"
  --tenants-file "$TENANTS" --human-control-config-revision "$CONTROL_REVISION")
# With OIDC selected, also: --oidc-config "$OIDC" --human-oidc-mapping-revision "$MAPPING_REVISION"
```

A command takes every owner lock of the installation for its whole duration, but opens only the selected tenant Store, which records a startup incarnation as a gateway start does; the union preflight may read the other tenant Stores but never opens them for writing, and they are not written. These locks are exclusive and taken without waiting: a command started while a gateway or another command holds them refuses at once with `owned_sources_busy`, and a gateway started during a command refuses at its startup. A long copy or archive therefore never stalls a live gateway; it runs only with the control stopped. Every command on a native Store therefore requires `--confirm-control-stopped`; `plan`, `verify` and `export` have no retention effect but are not read-only. Pass the gateway's `--max-events`; the payload cap is the one of the owned configuration, so `--audit-max-bytes` is refused with these options.

```sh
agentsandbox audit-retention plan --tenant-id "$TENANT" "${OWNED[@]}" --policy "$POLICY" \
  --checkpoint-dir "$CHECKPOINTS" --confirm-control-stopped
agentsandbox audit-retention apply --tenant-id "$TENANT" "${OWNED[@]}" --policy "$POLICY" \
  --through-seq "$LAST_SEQ" --expect-plan "$PLAN_SHA256" --checkpoint-dir "$CHECKPOINTS" \
  --archive-dir "$ARCHIVES/segment-1" --confirm-control-stopped
agentsandbox audit-retention verify --tenant-id "$TENANT" "${OWNED[@]}" \
  --archive-dir "$ARCHIVES/segment-1" --confirm-control-stopped
agentsandbox audit-retention export --tenant-id "$TENANT" "${OWNED[@]}" \
  --archive-dir "$EXPORTS/2026-11" --confirm-control-stopped
```

An owned epoch lasts at most 12 seconds (`MAX_EPOCH_TIME`), so a command holds one only for short checked phases. A first read epoch reads and verifies the head through the checked transaction of the tenant's source. The plan scan, archive writing and re-reading, verification, exports and backup copies then run outside any epoch, under the Store lock and the owner locks, and a second read epoch checks that the head did not move (`live_head_moved`; `backup_head_drift` for a backup). A retried `apply` looks up its recorded segment under the first epoch and re-reads the archive outside it. Every opening records a startup incarnation after the head that `plan` saw, so `apply` accepts the reviewed plan when only startup incarnation records of owned openings follow its planned head, that head is still in the chain with its hash, and the plan rebuilt at it has the reviewed hash; it records and returns that hash. A gateway opening in between records the same kind of incarnation and is accepted alike, provided it wrote nothing else. At most 1,024 such records may follow the planned head; beyond that, or after any other event, `apply` refuses with `plan_mismatch`: plan again. `apply` takes the owner's write epoch only for its reclaim transaction, which deletes the segment's leaf events with exact byte and class accounting, records the segment, and inductively validates the catalog, tenant binding, byte quota, segment ledger replay, and the new segment's retained digest and boundary before it commits (reusing the Store's validated opening snapshot instead of rescanning the remaining live chain): its duration grows with the segment rather than with the remaining live Store, so a shorter segment (`max_segment_events`) shortens the reclaim transaction. If the commit cannot be confirmed, for example after an expired write epoch, the command reports `retention_commit_unconfirmed` with the archive; retrying the same command returns the receipt if the segment was committed, or refuses `archive_destination_not_new` if it was not, and the operator then applies into a new directory. Opening time still grows linearly with Store size because each opening checks the whole Store outside any epoch; see [Store size, opening time and the owned epoch](../local/README.md#store-size-opening-time-and-the-owned-epoch) for measured figures and the remaining limit after an external write. The review, preservation and verification steps of the procedure below are the same; native V1 Stores require no `install` step.

Native V1 Stores carry the retention capability from creation; the historical `audit-retention install` subcommand was removed with Legacy format 13 support ([decision](../../engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)). A native Store created before the capability existed has no retention marker and never gets one; recreate it, local bases being disposable. On a native Store the marker is validated like an installed one (control namespace and previous head); unlike the native catalog markers, its exact position in the creation prefix and the first receipt are not bound.

## Step-by-step procedure (native V1 tenant Store)

Run every command as the control account, with the same `--max-events` and owned source arguments (`"${OWNED[@]}"`) as the gateway. Stop the gateway, dashboard and brokers of the tenant first; every subcommand requires `--confirm-control-stopped`. This is an operator attestation, not runtime fencing; the commands also hold the owner lock and the SQLite write lock for their checked transaction. Native V1 Stores already include the retention capability from creation (no legacy `install` or `--data` path exists in V1).

1. **Optional, recommended with signed checkpoints.** Sign the current head (`ai-guard-audit-checkpoint create`) and let the anchor holder advance the independent anchor.
2. **Plan.** Opening the tenant Store records a `control.review_authority.incarnation` event. Planning preserves the events to be archived and the segment ledger.

   ```sh
   agentsandbox audit-retention plan --tenant-id "$TENANT" "${OWNED[@]}" --policy "$POLICY" \
     --checkpoint-dir "$CHECKPOINTS" --confirm-control-stopped
   ```

   `plan` and `apply` require an explicit choice: pass every checkpoint directory of the tenant (`--checkpoint-dir`, repeated for continuation directories), or attest `--without-signed-checkpoints`. Without one of them the command refuses. A reclaimed event at a signed position whose sequence is still within the live head makes `ai-guard-audit-checkpoint verify` refuse that position with `database_diverged` (`database_truncated` is reported when the live head is shorter than the signed position).

   Review `plan.first_seq`, `plan.last_seq`, `plan.reclaimed_events`, `plan.reclaimed_by_class`, `usage_before` and `usage_after_reclaim`. Keep `plan_sha256`.
3. **Apply** the reviewed plan into a new directory under an existing private parent:

   ```sh
   agentsandbox audit-retention apply --tenant-id "$TENANT" "${OWNED[@]}" --policy "$POLICY" \
     --through-seq "$LAST_SEQ" --expect-plan "$PLAN_SHA256" --checkpoint-dir "$CHECKPOINTS" \
     --archive-dir "$ARCHIVES/segment-1" --confirm-control-stopped
   ```

   `apply` recomputes the plan inside its transaction and refuses with `plan_mismatch` if anything changed; on a native Store, startup incarnation records written after the planned head (at most 1,024) are the only accepted change (see [Native V1 tenant Store](#native-v1-tenant-store)). It writes and re-reads the archive before it removes anything.
   If the response is lost or `retention_commit_unconfirmed` is reported, keep the archive and retry the same command. Once the recorded plan and the archive both verify, the command returns the original receipt without reclaiming again. If it cannot confirm the receipt, run `verify` with the archive and review the result before planning another apply.
4. **Preserve the archive.** Copy the archive directory to two durable locations and record its `manifest_sha256` out of band. Deleting an archive makes its prefix unverifiable.
5. **Verify**, then restart the control plane:

   ```sh
   agentsandbox audit-retention verify --tenant-id "$TENANT" "${OWNED[@]}" \
     --archive-dir "$ARCHIVES/segment-1" --confirm-control-stopped
   ```

6. **Optional.** Sign the new head, which now includes the retention record.

Run `plan` and `apply` again for each further segment; each new archive chains to the previous one.

## Verify end to end

`verify` records a `control.review_authority.incarnation` event when it opens the tenant Store. Verification preserves the archives and existing events while checking the following.

- the live chain, including the sparse prefix: each kept event hashes to itself, each segment keeps exactly its accounted events and its boundary;
- that every segment has its archive, whose manifest digest the live ledger records;
- that every archive is a valid chain from the end of the previous one, starting from the zero hash;
- that every kept event is byte-identical to its archived copy and every missing event is one that the segment was allowed to reclaim (`unaccounted_loss` otherwise);
- the reclaim accounting and the persisted view snapshots, recomputed from the archives;
- that no live event reuses the identifier of a reclaimed one.

An archive passed to `verify` that the ledger does not reference is reported as a warning `orphan_archive`: it is what an interrupted `apply` leaves, and nothing it holds was reclaimed.

While the gateway runs, `agentsandbox verify-audit --archive-dir A1 --archive-dir A2 …` first asks the gateway for its integrity check, which covers the live chain, its sparse prefix and the per-segment commitment to the rows kept live (`retained_sha256`). It then verifies every archive against the retention ledger that the gateway reports: chain from the zero hash, manifest digests, reclaim accounting and view snapshots. On a store with segments, `verify-audit` fails when an archive is missing.

## Verifiable export

`export` writes the same archive format for a contiguous live range, without reclaiming anything, into a new directory. `verify --archive-dir` then checks it against the live store. Use it to hand an auditor a verifiable copy of recent history.

```sh
agentsandbox audit-retention export --tenant-id "$TENANT" "${OWNED[@]}" --archive-dir "$EXPORTS/2026-11" --confirm-control-stopped
```

## Verified backup of a native Store

`agentsandbox audit-backup` copies a native V1 tenant Store (format 15 or format 16) into a **new** private directory and proves the copy. Returning a backup to service is outside V1, by the [maintainer decision of 29 November 2026](../../engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright): V1 delivers the verified backup only, the software is not distributed, and local development and test bases are disposable and may be recreated. Copying `tenant.sqlite` back in place is not a restore: the owned manifest binds each tenant Store to the physical identity of its file, so the owned startup refuses a copy at another inode, even at the original path.

```sh
agentsandbox audit-backup create --tenant-id "$TENANT" "${OWNED[@]}" \
  --backup-dir "$BACKUPS/2026-11-29" --confirm-control-stopped
agentsandbox audit-backup verify --tenant-id "$TENANT" --backup-dir "$BACKUPS/2026-11-29"
```

`create` opens the owned sources like the other native commands (startup incarnation, `--confirm-control-stopped`), reads the live head under a first short read epoch, copies the Store with the SQLite backup API into `tenant.sqlite`, then proves the copy: exact catalog, tenant binding, chain verified from its genesis including a sparse retained prefix, control projections, retention ledger and `PRAGMA integrity_check`. It reads the live head again under a second short read epoch, and only then writes `backup-manifest.json` (`ai-guard.audit.backup.v1`): tenant, installation and source identifiers, format, head sequence and hash, stored events, archived prefix and segment count, size and SHA-256 of the copy. A directory without a manifest is not a backup; a refused `create` names it as `incomplete_backup`. `create` and `verify` accept both native formats 15 and 16 (`backup_requires_native_format` refuses older or non-native formats); retention pruning (`audit-retention`) maintains its own format gates separately.

`verify` opens no live source and needs no stop. It disables trusted schema objects, checks the manifest, the size and SHA-256 of the copy, then the copy itself (header and exact catalog before any other query) against the heads of the manifest and against the installation and source named by the copy's durable anchor, and that the copy is unchanged after these read-only checks. It proves that a backup is consistent with its manifest, not that it is authentic: the manifest is not signed, so whoever can rewrite both files can produce a consistent pair. Record the manifest SHA-256 out of band and keep at least two copies of each backup directory, like the retention archives.

## Results and errors

Each command prints one JSON document. Exit status `0` is success, `2` a refusal with a closed code (the requested retention reclaim, archive or backup is not applied; note that any command that opens owned sources still appends one startup incarnation record to the tenant Store head — see [Limits](#limits)), `1` an operational error.

| Code | Meaning | What to do |
|---|---|---|
| `retention_capability_missing` | A Store has no retention capability marker (historical format 13 path; `audit-retention install` was removed in V1) | Use or recreate a native V1 Store, which carries the capability from creation |
| `control_stop_attestation_required` | An owned-source command without `--confirm-control-stopped` | Stop the gateway, dashboard and brokers, then pass it |
| `owned_tenant_source_missing` | The owned sources hold no tenant Store for `--tenant-id` | Check the tenant and the manifest |
| `retention_requires_format` | The requested retention operation refuses the Store format | Check the physical format before applying a plan. The native V1 pruning path requires format 15. |
| `policy_invalid` | The policy is malformed, keeps less than 24 hours or lists classes out of order | Fix the policy |
| `nothing_to_reclaim` | No event of the admitted range can be reclaimed yet | Wait, or review the policy |
| `range_invalid` | `--through-seq` is outside the admitted range | Plan again |
| `plan_mismatch` | The store changed since the plan was reviewed: an event other than a startup incarnation record, or more than 1,024 of them, follows the planned head | Plan again |
| `archive_destination_not_new` | The archive path exists | Choose a new path |
| `archive_destination_unavailable` | The parent is missing or not a private directory | Create a private parent (`0700`) |
| `archive_destination_reserved` | The archive shares the physical SQLite parent and its name is reserved by SQLite or uses non-ASCII characters | Choose an ASCII name outside the SQLite namespace or another private parent |
| `archive_write_failed`, `archive_unverified` | The archive could not be written or verified | Keep the directory for diagnosis and run `verify` before applying again |
| `retention_commit_unconfirmed` | The archive is complete and the database did not confirm the commit, for example after an expired write epoch | Keep the archive and retry the same command: it returns the receipt if the segment was committed, or refuses `archive_destination_not_new` if it was not; then run `verify` and apply into a new directory |
| `owned_sources_busy` | A running gateway or another maintenance command holds the owned sources | Nothing was opened; stop it, then retry |
| `live_head_moved` | The live head changed between two epochs of one command | Nothing was reclaimed; an archive or export already written is named (`orphan_archive`, `unconfirmed_export`) and must not be used; stop the control and retry into a new directory |
| `backup_source_mismatch` | `verify`: the copy's durable anchor names another installation or source than its manifest. `create`: the live Store's anchor differs from its owned source, and nothing is published | `verify`: use another copy of the backup. `create`: keep the incomplete directory and report it as a defect |
| `reclaim_referenced_event` | A projection references an event selected for reclaim | Nothing was reclaimed; report it as a defect |
| `checkpoint_log_unavailable` | A `--checkpoint-dir` could not be read or belongs to another tenant | Nothing was changed; fix the path |
| `snapshot_too_large` | The legacy view snapshot exceeds 8 MiB | Nothing was reclaimed |
| `event_predates_archive` | An ordinary append declared at or before the archived horizon | The producer must send a new event |
| `backup_destination_not_new`, `backup_destination_unavailable`, `backup_destination_reserved` | The backup directory exists, its parent is not a private directory, or it is inside the SQLite namespace | Choose a new path under a private parent (`0700`) |
| `backup_requires_native_format` | The Store is not a native format 15 or format 16 Store | Use a native V1 Store at format 15 or format 16 |
| `backup_head_drift`, `backup_write_failed`, `backup_invalid` (`create`) | The live head moved, the copy could not be written, or it did not verify | Nothing changed in the live Store; keep the incomplete directory for diagnosis, stop the control and retry into a new directory |
| `backup_manifest_invalid`, `backup_digest_mismatch`, `backup_manifest_mismatch`, `backup_invalid`, `backup_tenant_mismatch`, `backup_unavailable` (`verify`) | The backup is incomplete, altered, of another tenant or unreadable | Use another copy of the backup |
| `archive_missing`, `archive_manifest_mismatch`, `archive_chain_invalid`, `archive_digest_mismatch`, `retained_event_diverges`, `unaccounted_loss`, `duplicate_event_id`, `snapshot_mismatch`, `export_diverges` | `verify` refusals | Restore the archive from a copy; investigate before any further retention |

## Limits

- The live chain is unkeyed. Against someone who can rewrite both the live store and its archives, only [signed checkpoints](../audit-signatures/README.md) with an independent anchor detect a coherent rewrite.
- Reclaimed human read audits and workload read receipts are verified as chained bytes; they are not re-validated against the identity or relay projections at their position.
- After a segment lists `workload_read`, an earlier binary cannot read the ledger: no downgrade. This class has no effect on Store16, where `reclaim_segment` refuses format 16.
- Event capacity counts stored events; the chain length keeps growing. Human read and workload audit budgets restart at each segment boundary.
- Structural events are never reclaimed by this version; see above.
- On a native Store16, `plan` validates the Store origin and uses its inherited format 15 catalog. The `reclaim_segment` stage of `apply` checks the physical format and rejects format 16. Effective pruning on Store16 remains unqualified. Auth5, G05 egress and full Store16 operator qualification remain separate work items. MySQL and the Compose volume are outside the current maintenance scope. Format 14 leaves the product. V1 delivers verified backups only.
- The read-only selection of a closed worker for sealing is **not served on a native Store** (`NOT_RUN`): it has no native caller, and its refusal of a pending export waits for native supervised worker admission (engineering items F/R1).
- `reclaim_referenced_event` stays as a defensive refusal shared by both paths. No native state reaches it, because every projection references structural events that are never reclaimed; no test exercises it.
- Every command, read-only ones included (`plan`, `verify`, `export`, `audit-backup create`), records one incarnation event in the selected tenant Store, beyond its ordinary budget. Another tenant at its absolute physical cap no longer blocks this maintenance. A tenant whose own Store has reached its absolute physical cap cannot be opened, even alone, because the opening needs that incarnation; an opening mode that records none is a follow-up (`NOT_RUN`).
- When `apply` accepts a plan reviewed at an earlier head, its retention record stores the reviewed plan hash but not that head: the hash can be recomputed only from the operator's `plan` output, which should be kept with the archive.
- Native owned sources no longer accept `--human-credentials-envelope` (removed with shared technical credentials in V1); pass `--human-sources-manifest`, `--tenants-file`, and `--human-control-config-revision` directly.
- A refused opening of the owned sources is an operational error (exit status `1`) whose message names no private value; preserve the sources, manifest and credentials and check the same items as for a refused gateway start.
