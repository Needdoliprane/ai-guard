# Prepare a session and send an instruction

[Français](README.fr.md)

## Dashboard with owned sources

Use a dashboard and gateway configured for `owned_sources`. Sign in with a named account and select a personal context. Ask the operator for the opaque launch target identifier and its current revision. The context must grant each action independently. [Owned sources](../identity/OWNED_SOURCES.md)

1. Open **Nouvelle session IA**, enter the published target and revision, then select **Préparer le lancement**. Review the retained preparation, its expiry and its audit receipt. Preparing leaves the worker and quota untouched.
2. Select **Lancer la session** to commit that preparation. The acceptance receipt identifies the session and its named grant. Check the broker and runtime observations for admission and startup.
3. If the launch result is unknown, use **Réessayer le même lancement** from the same context. This reuses the operation and preparation already submitted. The control can return an existing receipt after the preparation expires. A refusal during reconciliation leaves the original outcome unknown.
4. **Envoyer une consigne** requires a current conversation binding for the exact session, worker, attempt and input epoch. Review the destination before sending. Read the retained receipt to distinguish recorded, transmitted, acknowledged and unknown delivery. Acknowledgment concerns the provider protocol. Observe any resulting action separately.

To return to an existing session, open **Ressources** and choose **Consulter le canal** on a session you own. The dashboard reads the binding from the gateway. Select **Utiliser ce canal** when the channel is active and has time remaining. **Relire le canal** checks the current status. If the input epoch changes, select the new channel explicitly.

If your context grants sending and has no Resources view, open **Sessions** and enter the exact identifier of a session you own. The gateway still checks the context, tenant and session ownership.

With an admitted OIDC session, a preparation belongs to that session: the gateway records its authentication identifier and generation with the preparation. Only that session can reread it, replay it or launch it; after a logout, a new session of the same person is refused (`permission_denied`) and prepares again. The retained expiry is the earliest of the requested one, the personal context's expiry and the session's own deadline; the receipt shows the retained value. The launched session's grant can outlive the human session, but no broker effect happens without the current OIDC session. The broker refuses OIDC initiators until the control can check that session.

The current implementation covers the durable control-plane operations and the dashboard views. The broker composition exercises a controlled stdio child and a real owned Store in tests. The bridge from supervised production admission and the end-to-end runtime and provider paths remain open. [Session contract](../../engineering/SESSION_CONTROL.md) · [Qualification gates](../../engineering/PRODUCTION_READINESS.md)

## Provision a native session target

A native owned installation (SQLite 15 created fresh) launches only version 2 targets. A version 2 target carries its execution content: the designated owned broker (`broker_id`), that broker's private profile name, the opaque identity of the authorized source, and a closed launch template. The template fixes the command, profile, image reference and digest, limits, network, security preset, provider and output capture. The broker fills in only the session assigned by the launch, the runtime authority of its engine binding and the digest of the real filtered copy. The first native slice admits the generic provider with network `none`, a batch preset without engine logs, no credential, no provider resolution and no egress; any other combination is refused.

1. Stop the gateway, dashboard, ingress and brokers. The command takes the owner locks; a running gateway makes it refuse.
2. Write a private file (mode `0600`) holding one `ProvisionSessionLaunchTargetV1` command: a new `operation_id`, the expected previous revision (`0` for a new target), and the target record at `version: 2` with its sorted human `launchers` and its `execution` section. The file names no host path and no credential. Take `source_identity_hash` from `agentsandbox broker source-identity` on the designated broker ([owned execution profile](../broker/README.md#configure-an-owned-execution-profile)). The template must describe the launch that broker prepares: command `cwd` `/workspace`, the profile's image and policy profile, `cpu_millis` 2000, `memory_bytes` 1073741824, `pids_limit` 256, `fixed_sandbox_v2`, restart `no` and import policy 1. Target: the supervised reservation will compare the prepared launch to the template and refuse any difference; that member is not wired yet. Provisioning requires the designated broker's current grant (neither revoked nor expired) declaring an authority of the template runtime (`docker` or `podman`); otherwise it is refused with `PermissionDenied` and nothing is published. An owned broker profile runs Docker only until a native Podman start profile exists, so a Podman template has no broker to execute it yet.
3. Publish it with the explicit owned-source options of the gateway:

   ```sh
   agentsandbox human-sources provision-session-target \
     --human-sources-manifest /absolute/private/manifest.json \
     --human-credentials-envelope /absolute/private/technical-credentials.json \
     --tenants-file /absolute/private/tenants.json \
     --human-control-config-revision <revision> \
     --target-file /absolute/private/target.json \
     --confirm-control-stopped
   ```

   The standard output is the committed receipt with its audit sequence and hash. Running the same file again returns the same receipt (`replayed: true`); different content under the same `operation_id` is refused as a conflict. Provisioning a new revision closes every launch made on the previous one before its broker reserves it.
4. Restart the gateway. Only the broker designated by the revision a launch engaged can read that launch, through the owned execution routes: its material (`GET`) and its broker's launch inbox (`POST` with `Content-Type: application/json`, otherwise `400 owned_execution_invalid_request`). Another broker, including one a later revision designates, another tenant or a version 1 catalogue entry gets `404 owned_execution_not_found`, as for an absent launch. The designated broker gets `409 owned_execution_launch_closed`, and the inbox no longer lists the launch, when the target was re-provisioned or deactivated, the session was stopped, the deadline passed, or the initiator lost the right (inactive account, changed or inactive membership, `launch_session` withdrawn, no longer among the target's launchers). It gets `403 owned_execution_forbidden` when its current grant no longer declares an authority of the template runtime.

**Current state:** the provisioning command, the target validation, the broker reads of the launch material and inbox, and the broker's `execute-launch` entry up to its journal reservation exist with offline tests. While the owned decision member is not wired, the broker completes every launch reservation as a durable rejection `decision_unavailable`, before the start gate, the source and any preparation. The owned decision, the supervised reservation and the rest of the chain are delivered in later slices; the source identity check and the preparation after the start gate are therefore `NOT_RUN`, as are the Linux runtime and runtime execution (the offline tests run on Linux). A launch rejected with `decision_unavailable` stays rejected: once the decision member is wired, its initiator makes a new launch.

## Stop a native session

The initiator of a native session, or a holder of `stop_session` with a `metadata` share on the session grant, stops it with `POST /api/v1/human/owned/sessions/{session_id}/stop` and `{"version":1,"operation_id":"<uuid>"}` in its personal context ([API](../../api.md#arrêt-humain-dune-session-native--human-stop-of-a-native-session)). A session has one STOP; asking again returns the same receipt. A caller who may not stop it sees `404 not_found`, as for an absent session. A tenant administrator who holds `stop_session` can grant it to a member ([identity guide](../identity/README.md#enable-the-human-rights-capabilities)); the session's owner shares the session with `metadata`.

Only a local human's personal context can stop a session: an administration context is refused `403 permission_denied`, and an OIDC proof is answered `503 identity_unavailable` on the owned gateway, which does not serve OIDC for this route yet. In both cases nothing is requested. If the gateway answers `503 audit_unavailable`, nothing was requested. Use the broker's local emergency STOP on the broker host ([session control](../../engineering/SESSION_CONTROL.md#stopping-a-native-session)).

**Current state:** the gateway STOP, the broker's `StopInbox` read, its polling and the local emergency STOP exist with offline tests; stopping a running worker on a real runtime is `NOT_RUN`.

## Prepare and confirm on Legacy SQLite

The Legacy CLI uses a local named account and a personal context with `launch_session`. The operator provisions a fixed target for that account and organization. This procedure covers preparation and confirmation. Broker admission and runtime startup remain open for this profile.

### Operator maintenance

1. Use the existing tenant SQLite database at format 10–13. Stop the gateway, brokers and automatic restarts before setting `--confirm-control-stopped`. If needed, install the `human_rights_v2` marker first with `migrate-human-rights` and its own fresh backup. [Human rights migration](../identity/README.md#enable-the-human-rights-capabilities)
2. Set `tenant_db` and `tenant_id` to the source database path and tenant. Choose an unused `prepare_backup` path in a private directory, then install the separate preparation capability.

   ```sh
   agentsandbox enable-legacy-session-prepare \
     --data "$tenant_db" --tenant-id "$tenant_id" \
     --backup "$prepare_backup" --confirm-control-stopped
   ```

   Use the same audit capacity settings for both maintenance commands. The defaults match the gateway at 100,000 events and 256 MiB. Pass `--max-events` or `--audit-max-bytes` when the gateway configures a different limit, with the latter specified in bytes. If the gateway uses a private `--audit-capacity-file`, pass that file. With a tenant registry, save the tenant’s `audit_capacity_policy` object on its own in a private JSON file and pass that file. An incompatible ceiling or policy is refused before SQLite is opened. When a valid policy leaves the ordinary budget full, the write is refused to preserve the STOP and identity reserves.

   Keep the verified backup and the JSON report. `from_version` and `to_version` both report the existing store format. `backup_path`, `genesis_seq` and `genesis_hash` identify the backup and marker. A second installation is refused. If the report is lost, preserve the backup and inspect the tenant audit for `control.legacy_session_prepare.genesis` before retrying. The current migration to `owned_sources` refuses a database carrying this marker. [Human source maintenance](../human-sources-maintenance/README.md)

3. With the control still stopped, provision the target from a private JSON file referenced by `target_file`. Use `expected_revision: 0` and catalogue revision `1` for a new target. The target records the permitted local accounts, the broker incarnation and grant revision, and a fixed `generic` launch specification using `fixed_sandbox_v2` and `network: none` with no provider credential. [Target format](../../../src/control/session_control.rs) · [Broker grants](../workloads/README.md#prepare-a-broker-grant-or-revocation-from-the-cli)

   ```sh
   agentsandbox human provision-legacy-session-target \
     --data "$tenant_db" --tenant-id "$tenant_id" \
     --target-file "$target_file" --confirm-control-stopped
   ```

   To bind a target revision to the broker's local project, add `--broker-registry "$broker_registry"`. Use the broker host and the mount it will use for that project. Keep the Registry2 JSON in a private directory with file mode `0600`. In the profile named by the target's `broker_profile_id`, add a `legacy_named_sources` entry with the exact `launch_target_id`, the new catalogue revision as `target_revision`, and the absolute `source` under one of the profile's `source_roots`. The profile must match the database tenant and control namespace.

   The option derives the source identity and publishes a V2 target from a V1 input. For a V2 input it checks the supplied `source_identity_hash` against the same local mapping. Use the same file and option for a retry. Without the option, a historical V1 file remains V1 and an authorized operator can provision or replay an existing V2 file with its retained hash. Publish a new revision to change the source or add source identity to an existing V1 target. A filesystem that cannot report the source directory's creation time causes refusal before publication. Keep `workspace_manifest_digest` in the launch specification. It still identifies the filtered contents.

   Upgrade readers before the first V2 target is published. Readers that predate the new target record refuse that history even when the SQLite schema version matches. Authorized tenant audit readers can see the opaque source hash. Keep host paths in the private broker registry.

   The JSON receipt returns `target_id`, `target_revision`, `audit_seq` and `audit_hash`. Reusing the same target file and revision returns the same audit receipt with `replayed: true`. Give the named user the target ID and revision. Resume the Legacy gateway for the human requests below.

   Publishing an active target, preparing a launch and confirming it for the first time require a valid workload credential for the broker and incarnation named by the grant. After a revocation, restore a valid broker binding. Publish a new target revision when the grant revision changes.

### Named request and replay

Use the Legacy gateway origin in `gateway` and your private local `credential_file`. Keep the credential and request files under a private directory in regular files owned by the invoking account with mode `0600`. HTTP is available on loopback. For HTTPS with a private CA, pass `--gateway-ca-file` with the approved public CA bundle to each command.

```sh
agentsandbox human identity --gateway "$gateway" --credential-file "$credential_file"
```

Use the ID of the personal context in `context`. Save `prepare_request` as a private JSON file with `version` set to `1`, a new UUID `operation_id`, the operator’s `launch_target_id` and `expected_target_revision`, and an RFC 3339 `expires_at` within the validity of the context and credential.

```sh
agentsandbox human prepare-legacy-session --gateway "$gateway" \
  --credential-file "$credential_file" --context "$context" --request-file "$prepare_request"
```

Review the target, revision, expiry and audit receipt. The preparation leaves the worker and quota untouched and creates no session grant. Save `confirmation_request` as a private JSON file with `version: 1`, a new `operation_id`, and the same `launch_target_id` and `expected_target_revision`. Copy the original preparation request’s `operation_id` to `preparation_operation_id` and the receipt’s `input_hash` to `preparation_input_hash`.

```sh
agentsandbox human confirm-legacy-session --gateway "$gateway" \
  --credential-file "$credential_file" --context "$context" --request-file "$confirmation_request"
```

The confirmation receipt records `binding_ref`, `session_id`, `audit_seq` and `audit_hash`. It attests to a retained confirmation only. The broker admission, grant, worker reservation and start claim have yet to occur.

New confirmations use audit record version 2. The control retains the authorization revision and the earliest expiry of the preparation, personal context and local credential. Receipt replay preserves those bounds. A version 1 confirmation remains replayable with an unknown admission expiry.

Update readers before the first version 2 confirmation. A reader that predates the record reports the source as unhealthy after this write, even at the same SQLite schema version. Use the compatible backup and reconcile the retained authority before a downgrade. [Operations guide](../../operations.md)

After a lost response, keep the request file and replay the same command with the original operation ID and content. A successful replay sets `replayed: true` and returns the original audit receipt. The gateway rechecks the local identity, membership and current target permissions. Use `human identity` to obtain a fresh personal context if needed. Replaying Prepare still requires a valid request expiry. The gateway can return an already committed confirmation after the preparation expires. A conflicting request or an authorization refusal leaves the original outcome unresolved.

For `migration_required`, check that the preparation marker is installed. For `context_revoked` or `permission_denied`, check the current membership, personal context and target access before retrying. For `conflict`, reread the target revision and the retained request before choosing another operation.

On `e90e9b17`, `legacy_session_prepare_capability_is_explicit_and_survives_reopen` and `legacy_local_confirmation_survives_reopen_without_admission` pass on SQLite and the test router. They cover the explicit capacity options, refusals without writes and receipt replay. Recovery through a deployed gateway with a real broker remains `NOT_RUN`. [Tests](../../../tests/human_rights_migration.rs) · [Session contract](../../engineering/SESSION_CONTROL.md) · [Qualification gates](../../engineering/PRODUCTION_READINESS.md)
