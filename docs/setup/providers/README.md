# Codex, Claude Code and decision engines

[Français](README.fr.md) · [Setup index](../README.md) · [Local installation](../local/README.md) · [Trusted broker](../broker/README.md)

Configure three independent choices: your ai-guard identity, the coding client and its subscription/API authentication, and the decision engine used by the control plane. Signing into an IdP does not sign into Codex or Claude Code. A Jev key authorizes a control-plane decision service; it never belongs in a worker credential file.

> **Current scope (6 December 2026):** Direct unbrokered `agentsandbox run`, `worker-status` and `worker-stop` are removed and fail closed. Native `owned_execution` broker profiles support either strict offline (`network=none`) commands OR managed **`batch`** launches (`managed_clients: true` + `providers_file` + `policy_profile: "observe"` + `network: "none"` + mediated P1/G05 egress `broker_proxy_v1` + `egress_resolver`), ready to start via `make broker-docker-local ALLOW_ROOTFUL=1` or `make broker-podman-local` (qualified E2E on Docker & Podman rootless for Codex API `gpt-6-luna` and Claude Code API `claude-haiku-5-5` exact). `network: bridge`, `manual_credential_file`, `relay`, and `conversation + egress` remain explicitly refused fail-closed; interactive OAuth subscriptions (maintainer-run) and managed internal inference remain open.

## Prepare clients and provider profiles

Start the [local stack](../local/README.md) and keep its shell variables, engine and gateway URL. Choose a project without private credentials. Select a model available to your account and set a short task/time budget before starting: an API request can be billed by its provider, while a subscription follows that provider's eligibility and usage rules.

Build the worker with exact client versions. The following versions are explicit reference pins, not instructions to select the latest release:

```sh
"$AIGUARD_BIN" build --runtime docker --source . --codex-version 0.165.0 --claude-code-version 2.1.140
```

Use `--runtime podman` for Podman. Apply the explicit rootful exception from the local guide only if chosen for this installation. No range, wildcard or implicit latest version belongs in an approved image. Building the client does not log it in. To use a different supported version, rebuild deliberately and retain its resolved version/image identity with the session configuration. `build` hands the engine a private prepared copy of a fixed list of inputs, not the checkout itself, prints the engine's output only after a success and bounds each image build to 30 minutes. The local guide describes its temporary-directory requirement and its refusals, including a `.dockerignore` that differs from the one the CLI mirrors, under [prepared build and Compose sources](../local/README.md#prepared-source); [interruption, bounds and engine output](../local/README.md#interrupt-build-or-compose) and the [recovery of a retained copy](../local/README.md#prepared-source-retained) have their own sections.

Managed selection constructs the provider invocation; you do not supply its argv. `--client-profile` selects a provider profile, while `--profile` selects the ai-guard decision policy. Do not combine managed options with manual argv, a non-generic `--provider` or `--secret-env-file`.

For either Codex authentication mode, choose a model available to the selected account. This shell value is passed through `--model`; ai-guard does not read it as an environment setting:

```sh
AIGUARD_CODEX_MODEL="replace-with-your-approved-model-id"
```

## API credentials

Create a new private credential input outside the project. The parent below is created by `init`; create the file without overwriting anything:

```sh
(
  umask 077
  set -C
  cat .env.exemple.providers > "$AIGUARD_CONFIG/secrets/providers.env"
)
```

Open it in a private editor and fill only the keys you intend to use. Keep the regular file `0600` and its parent `0700`. The format is literal `NAME=value`: no `export`, shell interpolation or surrounding shell quotes. Do not source it. The example contains blank `OPENAI_API_KEY` and `ANTHROPIC_API_KEY`; a blank unselected entry does not supply a credential. Never place a key in command arguments, a prompt, a screenshot or Git.

Create profile references and inspect the configured choices:

```sh
"$AIGUARD_BIN" providers init --config-dir "$AIGUARD_CONFIG" --env-file "$AIGUARD_CONFIG/secrets/providers.env"
"$AIGUARD_BIN" providers status --config-dir "$AIGUARD_CONFIG" --json
```

`providers init` creates `providers.json` with `codex-api` and `claude-api`; it preserves an existing configuration and does not read the credential contents. `status` inspects configuration, not account validity or worker capabilities. Validate the resolved API choice and credential reference metadata offline before any execution with `providers check`:

```sh
"$AIGUARD_BIN" providers check --config-dir "$AIGUARD_CONFIG" \
  --client codex --auth-mode api --client-profile codex-api \
  --model "$AIGUARD_CODEX_MODEL" --json
"$AIGUARD_BIN" providers check --config-dir "$AIGUARD_CONFIG" \
  --client claude-code --auth-mode api --client-profile claude-api \
  --model claude-haiku-5-5 --json
```

Use an exact requested model such as `claude-haiku-5-5` rather than an alias. Live execution of managed Codex/Claude API sessions is outside V1 CLI operator scope: legacy unbrokered `agentsandbox run` was removed in V1, and V1 `owned_execution` broker profiles remain restricted to strict offline (`network=none`) commands. When managed brokered execution is enabled in a later release, `observe + bridge` remains an explicit choice (bridge permits outbound traffic and is not a destination allowlist), and data plus the selected credential must be treated as accessible to the provider client, code inside its worker and the engine authority.

## Subscription credentials

Obtain subscription credentials voluntarily through each provider's official flow, using a dedicated context outside the project. Do not copy a whole host home directory, search OAuth caches or extract the OS keychain. Keep API keys out of subscription inputs so that the selected authentication mode stays unambiguous.

For Codex, prepare a new private `CODEX_HOME` and request file credential storage. The official device flow is subject to your account/workspace settings:

```sh
mkdir -m 700 "$AIGUARD_CONFIG/secrets/codex-subscription" &&
  CODEX_HOME="$AIGUARD_CONFIG/secrets/codex-subscription" codex -c 'cli_auth_credentials_store="file"' login --device-auth
```

Use a compatible host Codex CLI solely for this deliberate login. Preserve an existing directory instead of overwriting it; choose another new private directory when necessary. Keep the resulting `auth.json` private (`0600`) and treat it as a password. The profile must reference a ChatGPT subscription credential, without a non-null API key. See [Codex authentication](https://learn.chatgpt.com/docs/auth?surface=cli).

For Claude Code, use its official subscription-token flow in a private, unrecorded terminal:

```sh
claude setup-token
```

Put the returned value in a new private file `<config-dir>/secrets/claude-subscription.env`, as the sole entry `CLAUDE_CODE_OAUTH_TOKEN=value`. Create/edit it privately with mode `0600`; do not put the value into a shell command or capture the token screen. Check subscription eligibility and expiration with the provider. This token is for the supported Claude Code authentication flow; it does not grant arbitrary account features. See [Claude Code authentication](https://code.claude.com/docs/en/authentication).

Create a **new** private `<config-dir>/providers-subscriptions.json`, leaving existing API profiles untouched. The [provided JSON example](../../../config/providers-subscriptions.example.json) contains the non-secret reference below; adapt the Codex path if you chose another directory:

```json
{
  "version": 1,
  "auto_priority": ["codex-subscription", "claude-subscription"],
  "profiles": [
    {
      "id": "codex-subscription",
      "revision": 1,
      "client": "codex",
      "auth_mode": "subscription",
      "credential": {
        "kind": "codex_auth_file",
        "path": "secrets/codex-subscription/auth.json"
      }
    },
    {
      "id": "claude-subscription",
      "revision": 1,
      "client": "claude_code",
      "auth_mode": "subscription",
      "credential": {
        "kind": "claude_oauth_env_file",
        "path": "secrets/claude-subscription.env"
      }
    }
  ]
}
```

Keep the configuration `0600` as well. Relative references resolve against its parent, not the project or working directory. Use normal file paths without links or traversal. The canonical Claude source name is `claude_oauth_env_file`; the previous spelling `claude_o_auth_env_file` remains accepted, and loading a configuration does not rewrite its file. Older binaries may reject files written with the canonical name. Inspect and preflight this selected file explicitly:

```sh
"$AIGUARD_BIN" providers status --config-dir "$AIGUARD_CONFIG" --providers-file "$AIGUARD_CONFIG/providers-subscriptions.json" --json
"$AIGUARD_BIN" providers check --config-dir "$AIGUARD_CONFIG" --providers-file "$AIGUARD_CONFIG/providers-subscriptions.json" \
  --client codex --auth-mode subscription --client-profile codex-subscription \
  --model "$AIGUARD_CODEX_MODEL" --json
"$AIGUARD_BIN" providers check --config-dir "$AIGUARD_CONFIG" --providers-file "$AIGUARD_CONFIG/providers-subscriptions.json" \
  --client claude-code --auth-mode subscription --client-profile claude-subscription \
  --model claude-haiku-5-5 --json
```

Add `--interactive` to `providers check` to validate interactive TTY profile resolution. As noted at the top of this guide, live execution of OAuth subscription Codex/Claude sessions through a brokered V1 stack is outside V1 CLI operator scope (legacy unbrokered `agentsandbox run` was removed, and V1 `owned_execution` broker profiles only execute strict offline commands). Terminal continuity and session recovery do not imply that a consumed start can be attached again.

## Explicit selection and Auto

An explicit client, mode and profile take precedence. The public choice, model, image and configuration provenance must be visible before authorization. `--model` overrides a profile model; it must be available through the selected account and mode. A subscription request never silently becomes a billed API request.

`--client auto --auth-mode auto` considers only profiles in the selected configuration. Configured subscriptions are considered before API profiles, then a compatible `default_profile` and explicit `auto_priority` resolve the choice. An unresolved ambiguity is refused. To make both modes available, create a deliberately reviewed configuration containing their profiles, unique IDs and explicit priority. An ambient API key or host CLI login does not add a profile.

Credential references are private control data. Only the selected credential is prepared for the worker. A changed source file does not rewrite an already authorized pending request: obtain a new decision for new credentials or changed execution settings. Preserve pending plans and bindings for reconciliation instead of editing them to force a restart.

### Subscription quota exhausted

If the provider reports a subscription usage limit, inspect the existing session before retrying; preserve its plan/binding and reconcile an uncertain runtime. An API credential, billing budget and available API quota are separate prerequisites. Neither the subscription refusal nor `providers status` establishes API availability.

If you explicitly choose billed API use, prepare the private [API credential and profiles](#api-credentials), then inspect the API configuration itself:

```sh
"$AIGUARD_BIN" providers status --config-dir "$AIGUARD_CONFIG" --providers-file "$AIGUARD_CONFIG/providers.json" --json
```

Use the file that actually contains `claude-api` or `codex-api`; a subscriptions-only file cannot supply them, and `providers init` does not merge profiles into an existing file. Preserve existing subscription inputs. For the new task, use the API command above with `--providers-file` naming that inspected file and explicit `--client claude-code --auth-mode api --client-profile claude-api` (or `--client codex --auth-mode api --client-profile codex-api`). Keep an approved model and task budget. The new task passes through ai-guard's normal policy authorization; it does not resume the previous subscription session or permit an automatic fallback if the API is refused.

## Choose the decision engine

| Engine | Intended use and boundaries |
|---|---|
| Deterministic Rust | Decisions without a model or external model credential. Rules have incomplete semantic coverage; unknown intent or transitive effects must stay explicit. |
| Real Jev | Authenticated TypeSafe decision service with model provenance. Its credential remains in the control plane. |
| Local Jev-like model | Containerized small model with pinned weights/runtime, bounded validated output and explicit uncertainty/timeouts. It is distinct from real Jev and cannot override a mandatory refusal. |

Select and record the engine independently from Codex/Claude and ai-guard SSO. Do not change engines silently after a refusal, outage or timeout. All engines retain central authorization, tenant isolation, mandatory audit and runtime confinement. See [local AI](../local-ai/README.md) for model preparation and resource limits, and [enterprise](../enterprise/README.md) for internal inference and offline deployment.

The gateway selector is `--jev-backend typesafe|rust-rules|local-openai`. An explicit flag takes precedence over `JEV_BACKEND`; the CLI does not read dotenv files. Without either selector, a legacy Jev URL selects TypeSafe, otherwise the mandatory Rust policy runs alone. The additional `rust-rules` backend is a finite veto catalogue after that policy. Parameters belonging to another backend are refused; clear stale Jev environment settings before changing modes.

| Backend | Gateway options | Result and provenance |
|---|---|---|
| `typesafe` | `--jev-url`, `--jev-model`, `--jev-key-file`; optional `--jev-min-confidence` (default `0.85`) | Provider-reported score and model, separate requested model and token counts |
| `rust-rules` | Optional `--jev-rules-catalog` for a private JSON file | Exact argv catalogue or validated managed-bootstrap structure; unknown input requires review; no confidence or token count |
| `local-openai` | `--jev-local-url`, `--jev-local-model`; optional separate `--jev-local-key-file` | Structured advisory result; provider Allow remains effective Review and blocks execution; no calibrated confidence |

The local URL is the complete **Chat Completions** route, for example `http://127.0.0.1:18090/v1/chat/completions`. `--jev-allow-local-http` explicitly permits loopback HTTP; other destinations require verified HTTPS. Masked requests and responses are capped at 65,536 serialized bytes, without silent input clipping. Connection and whole-request timeouts default to 2 and 5 seconds. Only `local-openai` accepts `--jev-local-timeout-seconds` from 1 to 12. Redirects and ambient proxies are disabled. Judge outages, invalid responses and uncertainty block the protected action.

For TypeSafe or local-openai HTTPS with a private CA, configure `gateway --jev-ca-file /absolute/path/public-ca.pem` (or `JEV_CA_FILE`; the flag wins). Only the explicit public bundle is trusted in this mode; without it, the existing embedded WebPKI roots apply, not the OS trust store. Chain, SAN and validity are still verified. Empty/private-key/malformed/oversized bundles, Rust-catalogue+CA, HTTP+CA and HTTP-opt-in+CA are refused before credentials are opened. The public CA digest participates in judge configuration provenance; it is not proof of a successful handshake. CA rotation needs a component restart. The [container TLS guide](../local-ai/TLS.md) supplies the exact projections and diagnostics. This option configures the gateway judge, not Codex/Claude, OIDC or every service.

New decision records include the resolved backend, selection source and a non-secret configuration fingerprint. Historical replays retain their original decision and provenance. Scores, models and tokens remain provider-reported data. The [official TypeSafe response types](https://github.com/typesafe-ai/typesafe-sdk-js/blob/main/src/types.ts) permit null input/output token counts; unknown counts never become zero.

For the built-in Rust catalogue, first initialize the base `agentsandbox` project volume and `mounted-secrets/native-binding` once with `agentsandbox up --initialize-new` (see the [local guide](../local/README.md)), then apply the [rules example](../../../.env.exemple.local-rules) and explicit override on the same `agentsandbox` project:

```sh
docker compose --env-file .env.exemple.local-rules -p agentsandbox -f deploy/docker/compose.yaml -f deploy/docker/compose.jev-rules.example.yaml up -d
```

Keep its configuration directory identical to the one passed to `init` and `up`. With Podman, use `podman compose` and `deploy/podman/compose.yaml`; retain the same rules override and `-p agentsandbox`. It adds no model, credential mount or outbound network. The built-in exact commands are `/usr/bin/id`, `/usr/bin/true` and `/bin/pwd`, without arguments. Managed Codex/Claude bootstrap is recognized only after complete resolution/argv/mode/model validation and the mandatory policy. That validates invocation structure, not the prompt or transitive actions.

Choose one judge override. When switching between Rust rules and TypeSafe, replace that file in the Compose command; combining both retains incompatible parameters and is refused.

A custom catalogue has this versioned shape:

```json
{"version":1,"allow_argv":[["/usr/bin/id"],["/usr/bin/true"],["/bin/pwd"]],"deny_argv":[]}
```

Use a private existing file (`0600`, with safe ancestors) and pass its path explicitly with `--jev-rules-catalog`. It is retained and revalidated. Keep entries non-secret: at most 128 entries, 32 arguments and 8,192 bytes per entry, within a 65,536-byte file. Unknown fields, duplicate/conflicting entries, relative executables and control characters are refused. Matching is exact, without shell expansion, prefix matching or semantic understanding. No match overrides the mandatory policy.

For real Jev, create a new private raw-key file `<config-dir>/secrets/jev`, mode `0600`. Enter **only the raw key** in an editor, without `JEV_API_KEY=`. Do not place it in `providers.env`. Refresh the control projection (`mounted-secrets/jev`, written as `0444` for the container secret mount; in `--container-listen` mode the gateway accepts the projected `0444` `/run/secrets/jev` secret, while host-mode `gateway` requires a `0600` key file):

```sh
"$AIGUARD_BIN" init --config-dir "$AIGUARD_CONFIG"
```

In your private Compose env file (`$AIGUARD_CONFIG/local.env`, with `COMPOSE_PROJECT_NAME=agentsandbox` matching the stack initialized via `agentsandbox up --initialize-new`), add the non-secret settings `JEV_URL=https://api.typesafe.ai/v1/systemone` and `JEV_MODEL=jev-latest`. Restart with the explicit override, retaining the same stack identity (`-p agentsandbox`):

```sh
docker compose --env-file "$AIGUARD_CONFIG/local.env" -p agentsandbox -f deploy/docker/compose.yaml -f deploy/docker/compose.jev.example.yaml up -d --force-recreate
```

With Podman, replace `docker compose` and the base file with `podman compose` and `deploy/podman/compose.yaml`; the Jev override path remains the same. The override mounts the Jev projection only into the gateway and adds **unrestricted outbound connectivity to that service**. Review that network decision separately from worker networking. CLI `up` does not load this override automatically. Keep it on every subsequent stack start that requires Jev.

The adapter uses the authenticated [System One API](https://docs.typesafe.ai/api/system-one) and a [Choice question](https://docs.typesafe.ai/primitives/choice) for `allow`, `deny` or `review`. `jev-latest` is an evolving alias: retain the actually returned model with the result. A decision score is not a calibrated probability of safety. Audit or decision-service failure blocks the protected action; removing a key is not a safe automatic fallback to another engine.

## Follow provider activity live

**Current state.** The legacy runner batch route is removed in V1; an owned gateway answers that route `503 identity_unavailable` before reading the body. The owned replacement is wired end to end on both sides: an owned gateway serves the full owned broker-execution profile (including decision, reservation, lifecycle and `ProviderActivity` members) on SQLite Store15 and Store16 (when `source16_egress_limits` is configured), `OwnedActivitySink` posts through the owned execution channel (`OwnedExecutionClient::post_worker`) with the channel dictionary, and the broker executor opens `LiveSession` with a `DeliveryGate` released once `StartClaim` commits so live batch delivery and terminal replay complete cleanly for managed Codex/Claude launches over `broker_proxy_v1` (`network=none`) on Docker and Podman rootless. `conversation + egress` and interactive OAuth subscriptions remain open; MySQL owned storage remains limited to `ResourcesRead` and `EventsReadMetadata`. [Batch delivery contract](../../api.md#provider-activity-event-batch).

ai-guard collects what Codex CLI and Claude Code officially expose while the session runs. Everything a client reports stays **declared**. ai-guard separately records its observations of container lifecycle, exit code, workspace changes, decisions and the collection channels.

**Stored size.** Before an event is stored, ai-guard masks its secrets and cuts every string longer than 32 KiB at a UTF-8 boundary, followed by the explicit marker `…[truncated]`. Such a record is incomplete and is never presented as the full text; the client's own output is not changed. An event still above 128 KiB after masking is refused, never stored in part.

**Target contract.** Once wired, the broker will post each spooled batch with its own owned binding to `POST /api/v1/owned/brokers/workers/{worker_id}/provider-activity`, with each event's spool position. The control plane will accept a batch only for a started attempt whose execution authority belongs to that broker's current grant. It will take the tenant from the credential, and the session and the correlation fields (`project_id`, `sandbox_id`, `agent_id`, `correlation_id`, `trace_id`) from the worker's admitted decision. Every event id will have to be the spool identity of that session and position. A worker credential will never be accepted there. A batch will be acknowledged once it is durable in the tenant audit, with the delivering broker recorded on each stored event, and the forwarder will advance its spool marker only after that acknowledgement. A different payload for a stored event will be a conflict. The collector's own facts (`activity.channel`, `activity.loss`, `activity.coverage`) keep a closed shape, and a batch ends at its coverage record.

Each run of the session forwarder logs to the execution owner's standard error as `provider_activity phase=delivery state=<s> [reason=<r>] [code=<execution code>] [gateway_http=<n>] [unconfirmed_events=<k>]`: `code=` appears only for a refusal carrying a closed execution code (`owned_execution_*`, never remote prose), `gateway_http` appears when an HTTP status was received, and `unconfirmed_events` appears when the count of local events without a delivery marker was verified (`reason` is omitted only for a legacy status-only runner refusal):

- `state=retained` reports the first temporary or transport refusal once; `state=unknown` replaces it when the count cannot be verified. The same batch is retried with a bounded backoff. An answer lost in transport, or one the broker cannot read (wrong media type, oversized or redirected), leaves the outcome unknown and is reported once with `reason=transport_unavailable` (without `gateway_http` when no HTTP status was received); a recognized temporary execution refusal carries `reason=temporary` and its `code=` (`owned_execution_unavailable` or `owned_execution_response_withheld`).
- `state=waiting reason=wait_for_operator` reports once (with `code=` when an execution refusal carries one) that the control plane waits for its operator, for example on an exhausted or unavailable audit, whether the Store refuses (`code=owned_execution_audit_unavailable`) or the gateway's audit budget does (`429 audit_*_budget_exhausted`, without `code=`). The batch is retried every 30 seconds while the session runs, so delivery resumes on its own if the operator restores the audit before the session's close drain ends.
- `state=blocked reason=<reason>` ends the run on a deterministic refusal: `stop` (with `code=` when an execution refusal carries one: for example forbidden, invalid, conflicting, out of sequence or unauthenticated), and the broker-side blocks without `code=`: `local_contract` (the batch does not match the owned contract and never left the broker), `unacknowledged` or `unrecognized` (including any envelope from another profile). The batch and its marker stay in the spool, and the backlog bound then makes the gated hooks refuse. A batch still in the spool after the close drain or a blocked state is replayed, for at most 30 seconds, only when the broker drives the same unsettled job to its terminal phase again in a later run. Owned job recovery is a later slice: until it exists, such a batch is not delivered automatically and stays in the spool as evidence.

- **Batch sessions.** Under the broker, the client's structured output (`claude --output-format stream-json`, `codex exec --json`) is read record by record as it arrives: visible messages, reasoning summaries, tool calls and results, commands (as display text, never as executable argv), file changes, plans and sub-agent delegations. A managed launch without the broker (`run`) collects its hooks live but still normalizes its structured output after the run.
- **Batch and interactive sessions.** The worker image installs managed hook configurations on its read-only root: `/etc/claude-code/managed-settings.json` (with `allowManagedHooksOnly`) and `/etc/codex/requirements.toml` (with `allow_managed_hooks_only`). The hooks call `/usr/local/bin/ai-guard-activity`, which hands each payload to the broker over a dedicated `exec` channel. The channel carries no credential and uses no network. A workspace `.claude/settings.json` or `.codex/config.toml` cannot add or remove these hooks. The bootstrap refuses to start a client whose managed configuration is missing or altered (`activity_unavailable`).
- **Blocking on audit loss.** `PreToolUse` and `UserPromptSubmit` are acknowledged only after their record is durable in the broker spool. If the spool is unavailable, the undelivered backlog is over its bound, or the session budget is exhausted, these hooks refuse the action, and the stdout reading of a batch session pauses for a bounded time. This applies when the hook client runs. Claude Code 2.1.295 and later also block when the hook itself fails (`onFailure: "block"`); with Claude Code 2.1.140 and Codex, a hook that crashes or times out lets the tool run.
- **Budgets and losses.** By default each session keeps at most 1,000 events and 2 MiB, with an undelivered backlog of 200 events or 512 KiB. The broker registry field `provider_activity` (`max_events`, `max_bytes`) raises them up to 5,000 events and 8 MiB; the backlog follows at one fifth of the events and one quarter of the bytes. Any loss is explicit: `activity.loss` events, and an `activity.coverage` summary at the end of the session with its counters per channel.
- **Size the tenant audit.** Audit retention is an offline operator action for native V1 SQLite format-15 stores (through their owned sources) and historical host SQLite stores at format 13 (format 16, MySQL and the Compose volume are not served). Automatic rotation is unavailable. Plan for at least 50 sessions before reaching either the audit event or byte limit. The default limits of 100,000 events and 256 MiB allow 100 sessions at 1,000 events each or 128 at 2 MiB each. `ai-guard-diagnose` warns below 50. [Audit retention and supported deployments](../audit-retention/README.md).
- **Sub-agents.** A Codex `spawn_agent` names the parent thread. An explicit link can still resolve after offline SQLite retention when both agent declarations are available to the reader. Claude hooks report sub-agents. The legacy SQLite reader can infer a parent when the call explicitly names its emitter and both events match by exact tool-call ID in one provider session. Both must be readable after the retention boundary, where the child must also be declared for the first time. Missing evidence, conflicting provider sessions in the same context, or exceeding the read budget leaves the parent unknown unless an explicit link resolves. The agent remains declared. [Sub-agent hierarchy after retention](../../adapters.md#reprise-de-la-hiérarchie-après-rétention-sqlite).

| Capability | Claude Code 2.1.140 | Claude Code 2.1.329 | Codex CLI 0.165.0 / 0.170.0 |
|---|---|---|---|
| Messages, tools and commands in batch | Implemented, not qualified | Implemented, not qualified | Primary thread only; sub-agents through hooks |
| Interactive (TTY) activity | Hooks: prompts, tools, sub-agents, last message of each turn | Same | Same; hosted web search not covered |
| Blocking when the audit is unavailable | When the hook client runs | Also when the hook fails | When the hook client runs |

"Not qualified" means fixture-tested parsers without an authenticated session for that version. Versions outside this table are unknown. No row is mediation: the client and its hooks run inside the untrusted worker, under the same user as the agent. Not covered: OpenTelemetry, client transcripts and rollout files, the Codex app-server, and actions an agent performs outside the client's hook points. See the [adapter contract](../../adapters.md#collecte-live) for the record mappings and limits.

## Diagnose provider problems

Before launching, use the same client, authentication mode, profile and model selectors with `providers check`. Add `--interactive` for a TTY session and pass the same `--providers-file` if you selected one.

```sh
"$AIGUARD_BIN" providers check --config-dir "$AIGUARD_CONFIG" \
  --client claude-code --auth-mode api --client-profile claude-api \
  --model claude-haiku-5-5 --json
```

If `check` exits before it emits a report, read the first error line. For the default `providers.json`, use `providers init` to create missing API profiles, or check ownership and permissions if the file exists. With `--providers-file`, verify the selected file and preserve existing profiles. Once a report is emitted, `credential_status` describes the credential reference for the resolved profile.

The report shows the resolved choice and `credential_status`. `present_unverified` reports a regular, single-link file owned by your account with mode `0600`. `absent` means the entry is missing under a checked parent. For `suspect`, check the referenced directory chain, ownership, mode and links. This offline check reads only reference metadata. Account access, credential contents and worker client capabilities still need verification.

| Result | Next action |
|---|---|
| Client missing or incompatible | Rebuild the approved worker with an exact compatible version; check the resolved image. A host installation does not install the worker client. |
| Credential missing, unsafe or login required | Check the explicitly referenced file, owner/private modes and chosen authentication mode. Complete the provider's official login or rotate the selected API key. Never substitute another mode silently. |
| Model unavailable or account refused | Verify that exact model and account entitlement with the provider; make a new explicit choice and request authorization again. |
| Subscription quota exhausted | Follow the [explicit API procedure](#subscription-quota-exhausted) only if you choose its separate billing and prerequisites. |
| Auto ambiguous | Select a profile explicitly or set a compatible default/priority in a new reviewed configuration. |
| Network or TLS error | Check the approved destination and trusted public CA chain. Do not disable TLS verification or open all worker destinations to repair a certificate error. |
| Timeout or partial output | Inspect session/runtime status before retrying. Preserve the original attempt and its uncertainty; an API retry may incur another charge. |
| Jev unavailable | Inspect the gateway decision-service configuration and control egress. Preserve the refusal; do not launch a worker on the host or switch engines implicitly. |

After an owned brokered task, inspect status and results with `broker status` / `broker result`, the nominative dashboard / audit APIs, and the [fresh-destination export procedure](../local/README.md#inspect-and-export-changes) (legacy `worker-status` was removed in V1). A client exit code or generated text does not prove all requested changes. [Provider events](../../../src/adapters.rs) have `provenance=declared`; their `coverage=observed` describes capture of a report, not independent observation of its effect. Launch authorization does not establish mediation before nested commands or remote Web/MCP actions; see [audit and coverage](../../operations.md#audit-sorties-et-couverture). Runtime observations keep their own provenance, and a durable audit record does not turn a declaration into an observed effect. Retain omission/truncation indicators rather than treating a bounded capture as a complete transcript.

Stop active sessions through the nominative human stop endpoint (`POST /api/v1/human/owned/sessions/{id}/stop` or the dashboard Stop action) or `broker cancel` and confirm observed terminal state before shutting down control services (legacy `worker-stop` was removed in V1). Revoke or rotate credentials through their provider when required. Preserve retained session bindings with the same confidentiality as credentials; do not erase them to manufacture a clean recovery.

## Replay the CLI and Chromium checks

From the repository root, use Python 3.11 or later on Unix with a working pseudo-terminal. The first command checks preflight and browser failure reporting using fixtures. The second drives two turns with a synthetic terminal program and checks that terminal settings are restored. Allow at least one minute for both commands.

```sh
python3 -B tests/e2e/test_run_provider_preflight.py ProviderPreflightTests ProviderBrowserStageTests
python3 -IB tests/e2e/interactive_driver.py --self-test
```

Build `agentsandbox` and `ai-guard-diagnose` from the same checkout. Place both executables side by side and set `QA_BIN` to the absolute path to `agentsandbox`. This preflight exercises the eight client, authentication and transport combinations with present and missing fixture references.

```sh
cargo build --locked --bin agentsandbox --bin ai-guard-diagnose
QA_BIN="$PWD/target/debug/agentsandbox"
AI_GUARD_QA_PROVIDER_CLI="$QA_BIN" \
  python3 -IB tests/e2e/test_run_provider_preflight.py InstalledDiagnosticTests -v
```

For a live provider run, prepare a dedicated stack with loopback gateway and dashboard origins, the bundle from the same checkout, Node, Playwright and a usable Chromium. The reference runs used Codex `0.170.0` and Claude Code `2.1.329`. Build the worker with those exact versions and supply its immutable local image ID. Use a private profiles file and its configured authentication mode. Choose a new evidence directory under an existing parent.

```sh
umask 077
python3 -B tests/e2e/run_provider_case.py \
  --bin "$QA_BIN" --config-dir "$QA_CONFIG" \
  --gateway "$QA_GATEWAY" --dashboard "$QA_DASHBOARD" \
  --runtime docker --runtime-endpoint "$QA_RUNTIME_ENDPOINT" --image "$QA_WORKER_IMAGE_ID" \
  --client claude-code --auth-mode api --client-profile "$QA_CLAUDE_API_PROFILE" \
  --providers-file "$QA_PROVIDERS_FILE" --transport batch \
  --evidence-dir "$QA_EVIDENCE" --worker-provenance
```

The harness selects `claude-haiku-5-5` for Claude Code and `gpt-6-luna` for Codex. Use `--client codex` with its own profile. `--auth-mode subscription` requires a subscription profile and its provider login. Use `--transport tty` with a QA configuration dedicated to that run. For Podman, use `--runtime podman --runtime-endpoint local`. Add `--allow-rootful-runtime` according to the exception selected in the local guide. If Playwright is installed separately, set `CODEX_PRIMARY_RUNTIME_NODE_MODULES` to its absolute `node_modules` path. Set `PLAYWRIGHT_CHROMIUM_EXECUTABLE` to select a local Chromium.

Retain `result.json`, worker provenance and dashboard evidence for each combination. For a browser failure, retain the sanitized HTML and PNG when the harness can capture the page. [Local stack setup](../local/README.md) · [Validation coverage](../../engineering/TEST_STRATEGY.md)

If a TTY attempt fails and the harness verifies the exact terminal worker
with its quota released, `tty_failure_audit` in `result.json` gives the
tenant chain verification result. `verified` includes the event count and
chain head from `verify-audit`. `unavailable` records a failed verification.
The TTY verdict retains its own failure stage.
