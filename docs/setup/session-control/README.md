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

   A target in SQLite Store 15 or 16 can keep its existing opaque reference. This build reads earlier targets without a name and preserves their recorded hashes. To show a short public label to authorized users, set `target.display_name`. Once a named revision is published, the previous build rejects the new field when it replays that tenant’s history.

   Before publishing the first named revision, also stop automatic restarts. Create a backup of each native tenant Store in a new private directory with `agentsandbox audit-backup create`, then check it with `agentsandbox audit-backup verify`. Keep the original installation intact. V1 supports a verified offline backup. Returning that copy to service is outside V1 because the manifest binds each Store to the physical identity of its file. The owned gateway refuses a copy placed at the original path. [V1 backup procedure and files to retain](../human-sources-maintenance/README.md#v1-backup-restore)

2. Write a private file (mode `0600`) holding one `ProvisionSessionLaunchTargetV1` command: a new `operation_id`, the expected previous revision (`0` for a new target), and the target record at `version: 2` with its sorted human `launchers` and its `execution` section. The file names no host path and no credential. Take `source_identity_hash` from `agentsandbox broker source-identity` on the designated broker ([owned execution profile](../broker/README.md#configure-an-owned-execution-profile)). The template must describe the launch that broker prepares: command `cwd` `/workspace`, the profile's image and policy profile, `cpu_millis` 2000, `memory_bytes` 1073741824, `pids_limit` 256, `fixed_sandbox_v2`, restart `no` and import policy 1. Target: the supervised reservation will compare the prepared launch to the template and refuse any difference; that member is not wired yet. Provisioning requires the designated broker's current grant (neither revoked nor expired) declaring an authority of the template runtime (`docker` or `podman`); otherwise it is refused with `PermissionDenied` and nothing is published. An owned broker profile uses `prearmed_start_profile` mode `docker_minimal` for Docker or `podman_minimal` for Podman.
3. Publish it with the explicit owned-source options of the gateway:

   ```sh
   agentsandbox human-sources provision-session-target \
     --human-sources-manifest /absolute/private/manifest.json \
     --tenants-file /absolute/private/tenants.json \
     --human-control-config-revision <revision> \
     --target-file /absolute/private/target.json \
     --confirm-control-stopped
   ```

   The standard output is the committed receipt with its audit sequence and hash. Running the same file again returns the same receipt (`replayed: true`); different content under the same `operation_id` is refused as a conflict. Provisioning a new revision closes every launch made on the previous one before its broker reserves it.
4. Restart the gateway. Only the broker designated by the revision a launch engaged can read that launch, through the owned execution routes: its material (`GET`) and its broker's launch inbox (`POST` with `Content-Type: application/json`, otherwise `400 owned_execution_invalid_request`). Another broker, including one a later revision designates, another tenant or a version 1 catalogue entry gets `404 owned_execution_not_found`, as for an absent launch. The designated broker gets `409 owned_execution_launch_closed`, and the inbox no longer lists the launch, when the target was re-provisioned or deactivated, the session was stopped, the deadline passed, or the initiator lost the right (inactive account, changed or inactive membership, `launch_session` withdrawn, no longer among the target's launchers). It gets `403 owned_execution_forbidden` when its current grant no longer declares an authority of the template runtime.

**Current state:** the provisioning command, target validation, broker reads of the launch material and inbox, owned decision and supervised reservation, and native Docker execution with filtered copy and audited export exist and have automated tests (`tests/v1_native_e2e.rs` software and real-engine tests). A launch rejected before start stays rejected: its initiator submits a new launch.

## Stop a native session

The initiator of a native session, or a holder of `stop_session` with a `metadata` share on the session grant, stops it with `POST /api/v1/human/owned/sessions/{session_id}/stop` and `{"version":1,"operation_id":"<uuid>"}` in its personal context ([API](../../api.md#arrêt-humain-dune-session-native--human-stop-of-a-native-session)). A session has one STOP; asking again returns the same receipt. A caller who may not stop it sees `404 not_found`, as for an absent session. A tenant administrator who holds `stop_session` can grant it to a member ([identity guide](../identity/README.md#enable-the-human-rights-capabilities)); the session's owner shares the session with `metadata`.

Only an authorized personal context (local nominative credential or admitted native OIDC session with the required authority) can stop a session (`200` on both the owned gateway and the dashboard proxy): an administration context is refused `403 permission_denied`. Nothing is requested on refusal. If the gateway answers `503 audit_unavailable`, nothing was requested. Use the broker's local emergency STOP on the broker host ([session control](../../engineering/SESSION_CONTROL.md#stopping-a-native-session)).

**Current state:** the gateway STOP, the broker's `StopInbox` read, its polling and the local emergency STOP exist with offline tests; stopping a running worker on a real runtime is `NOT_RUN`.

## Prepare and confirm on Legacy SQLite

> [!NOTE]
> **Historical (removed in V1):** Legacy SQLite stores (formats 10–13), `--human-source-mode legacy`, `--audit-capacity-file`, `agentsandbox enable-legacy-session-prepare`, `agentsandbox human provision-legacy-session-target`, `agentsandbox human prepare-legacy-session`, and `agentsandbox human confirm-legacy-session` were removed in native V1. New installations initialize a fresh Store15/Store16 owned source and follow [Dashboard with owned sources](#dashboard-with-owned-sources) and [Provision a native session target](#provision-a-native-session-target). See also [Identity](../identity/README.md) and [SSO](../sso/README.md).

In pre-V1 installations, the Legacy SQLite path required installing a separate `control.legacy_session_prepare.genesis` marker on a format 10–13 database, provisioning a fixed target offline, and submitting legacy CLI prepare/confirm JSON requests. None of those commands or legacy flags remain active in V1; keep any historical format 10–13 database read-only and archived rather than attempting to open it with a V1 native owned gateway.

Native session preparation, launch, messaging and STOP are covered on Store15/Store16 by the native unit and E2E suites (historical legacy-migration tests were retired in native V1). [Native session tests](../../../src/audit/owned_session_tests.rs) · [Native E2E suite](../../../tests/v1_native_e2e.rs) · [Session contract](../../engineering/SESSION_CONTROL.md) · [Qualification gates](../../engineering/PRODUCTION_READINESS.md)
