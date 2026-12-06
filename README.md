# ai-guard

[English](README.md) · [Français](README.fr.md)

ai-guard is an open source, local-first control plane for running supervised commands in isolated project copies, with policy authorization, durable per-tenant audit, one unified OVPT dashboard, change inspection and verified export to a new destination.

The trusted Rust CLI and execution broker control Docker/Podman workers. A separate Rust gateway serves the API and audit; a containerized Rust dashboard serves the static TypeScript interface (zero runtime npm dependencies). Each tenant has its own authenticated scope and SQLite Store15/Store16 database (or MySQL 8.4 TLS/mTLS storage with explicit V1 read limits). Workers receive neither the container-engine socket nor the original project mount. When explicitly enabled via `--aifm-config <path>`, the same gateway binary also exposes the opt-in **Mode 2 AIFM-023** installation-scoped machine control plane for hardened Kubernetes `batch/v1` Jobs ([EN](docs/aifm-integration.md) · [FR](docs/aifm-integration.fr.md)); when explicitly enabled via `--guard-v1-config <path>` (with optional native `--tls-cert`/`--tls-key`/`--mtls-ca-cert`), it exposes the opt-in **Mode 3 Unleash GuardPort v1/v1.1** facade ([EN](docs/unleash-guard-v1.md) · [FR](docs/unleash-guard-v1.fr.md)). Omitted by default, both machine namespaces return uniform opaque `404` with no `Allow` header.

Local use needs no ai-guard cloud account. You build and distribute images from the supplied Dockerfiles; no public prebuilt ai-guard image is required. The [French V1 quickstart](docs/quickstart.md) and [manual index](docs/setup/README.md) cover the delivered V1 flows and full product contract; [V1 delivery summary](docs/engineering/V1_DELIVERY.md) and [implementation status](docs/engineering/CURRENT_STATE.md) identify what is delivered, qualified or outside V1 scope.

Production qualification remains open. Explicit V1 scope boundaries — including no direct brokered Codex/Claude CLI execution on `owned_execution` broker profiles, no interactive OAuth subscriptions or internal inference profile, no runtime egress sidecar enforcement, no Kubernetes worker launch (`execution_available=false`), no OIDC or offline retention on MySQL, and no physical multi-broker federation — are tracked in the [validation register](docs/engineering/VALIDATION.md) and [production gates](docs/engineering/PRODUCTION_READINESS.md).

## Quick-start environments (`Makefile`)

After `git pull`, run `make help` to list ready-to-test targets. Every target checks prerequisites, builds the Rust CLI and images/frontend, starts the selected environment with an isolated private `0700` directory under `$HOME/.ai-guard-dev`, and prints access URLs, `0600` credential paths (never printed in cleartext), verification commands, and clean stop commands:

```sh
make help                                  # List all targets, options and examples
make native-local-sqlite PROFILE=debug     # Native host SQLite Store15 + 2026 UI + rust-rules (fastest)
make docker-local-sqlite ALLOW_ROOTFUL=1   # Full local Docker + SQLite (omit ALLOW_ROOTFUL=1 on rootless)
make podman-local-sqlite                   # Full local Podman rootless + SQLite
make docker-local-sqlite-rules ALLOW_ROOTFUL=1   # Docker + SQLite + rust-rules (0 API key, 0 egress)
make docker-local-sqlite-jev ALLOW_ROOTFUL=1 JEV_KEY_FILE=~/.secrets/jev.key  # Docker + real TypeSafe Jev
make docker-local-qwen ALLOW_ROOTFUL=1     # Containerized local AI Qwen2.5-0.5B (<= 1 GB RAM)
make docker-local-sso ALLOW_ROOTFUL=1      # Local loopback Keycloak OIDC discovery DEMO (Docker)
make podman-local-sso                      # Local loopback Keycloak OIDC discovery DEMO (Podman)
make docker-local-mysql-tls                # Hardened MySQL 8.4 TLSv1.3 (REQUIRE SSL)
make docker-local-mysql-mtls               # Hardened MySQL 8.4 mTLS X.509 (REQUIRE X509)
make k8s-preflight                         # Read-only Kubernetes docker-desktop preflight (0 mutation)
make status                                # Status & /healthz probes across active environments
make verify-audit                          # Verify tenant SQLite audit hash chain via gateway
make down-all                              # Stop all Makefile-managed stacks (preserves volumes/audits)
```

## Start locally

You need Git, the Rust toolchain selected by [rust-toolchain.toml](rust-toolchain.toml), a running Docker engine with Compose, and a project directory to copy. Rootless operation is required by default. To use Docker Desktop or another engine that does not report rootless operation, pass `--allow-rootful-runtime` to `doctor`, `build` and `up` (and set `"allow_rootful_runtime": true` in the broker profile when running an owned broker). When the engine diagnostic reports `rootless=false`, `up` writes a warning to standard error. For a rootless Podman installation with a compatible Compose provider, see the [local guide](docs/setup/local/README.md).

Run from the source distribution's root. Replace `AIGUARD_PROJECT` with an existing absolute path. Keep the private configuration outside that project and this checkout. Prepare build dependencies and images before disconnecting an offline installation.

```sh
cargo build --release --locked
AIGUARD_BIN="$PWD/target/release/agentsandbox"
AIGUARD_DIAGNOSE="$PWD/target/release/ai-guard-diagnose"
AIGUARD_CONFIG="$HOME/.ai-guard"
AIGUARD_PROJECT="/absolute/path/to/your/existing/project"
AIGUARD_GATEWAY="http://127.0.0.1:8787"
"$AIGUARD_BIN" init --config-dir "$AIGUARD_CONFIG"
"$AIGUARD_BIN" doctor --runtime docker
"$AIGUARD_BIN" build --runtime docker --source .
```

`init` prepares the private control configuration directory (`0700`) without creating shared technical `runner` or `viewer` credentials. Native V1 installations use nominative human identities (local accounts via `initialize-native` or OIDC/SSO via `setup prepare`) and enrolled broker identities (`broker-identity enroll`), each with its own native Store15/Store16 SQLite database or configured MySQL storage. Keep the configuration directory, credentials and data private. See the [local identity guide](docs/setup/identity/README.md) or [SSO guide](docs/setup/sso/README.md) for bootstrapping accounts and owned sources.

`build`, `up` and `down` prepare bounded private copies of their selected source inputs before handing them to the engine. Retain the printed source digest and actual command result. The [prepared-source procedure](docs/setup/local/README.md#prepared-source) explains the fixed input set, temporary-directory requirements, refusals and retained copies after an unknown termination. This preparation does not establish reproducible images or runtime qualification.

Before starting services, inspect the configuration:

```sh
"$AIGUARD_DIAGNOSE" --config-dir "$AIGUARD_CONFIG"
```

The [diagnostic](docs/setup/diagnostics/README.md) is read-only and offline by default. It launches nothing and reports what was not checked or is unavailable. It describes files that the inspected files name as a credential by their metadata and flags any that it opened before identifying their role. It does not validate credential contents, account access, SQLite integrity or signed checkpoints. Resolve errors and unknowns and read the limits even when the report says `OK`. Add `--json` for the structured report.

First-run initialization on an empty project volume requires `--initialize-new` together with the initial nominative local operator identity:

```sh
# First start (initializes the local V1 Store and nominative operator):
"$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_CONFIG" \
  --initialize-new --initial-operator-name "Alice" --initial-operator-organization "local-org"

# Subsequent restarts of the already-initialized stack:
"$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_CONFIG"
"$AIGUARD_BIN" healthcheck --url "$AIGUARD_GATEWAY/healthz" --url http://127.0.0.1:4000/healthz
```

Open `http://127.0.0.1:4000` and sign in with the private nominative operator credential written by `--initialize-new` at `$AIGUARD_CONFIG/native-local/credential` (or with a local credential from `initialize-native` / OIDC SSO login). Select your authorized personal or administration context; all role and tenant restrictions are enforced server-side in Rust.

The default stack name is `agentsandbox`, with the loopback ports above. Use `--stack-name`, `--gateway-port` and `--dashboard-port` with a separate private configuration for a second stack. Pass its name to `down` with the same `--config-dir`, engine and source. [Run a second stack](docs/setup/local/README.md#named-stack) · [Inspect a CLI stack](docs/setup/local/README.md#cli-up-stack)

## Run, follow and inspect a session

For named operator access, follow the [owned dashboard session guide](docs/setup/session-control/README.md) and the [trusted broker guide](docs/setup/broker/README.md#configure-an-owned-execution-profile) to enroll an owned broker (`broker serve --enforcer-full3-new <role>`), provision and launch a session target, inspect durable receipts, recover a lost launch response and verify instruction delivery. Direct legacy `run` (without `--broker-*`), `worker-status`, `worker-resume`, `worker-stop` and `export-workspace` were removed in V1.

Each worker runs in an isolated container from a filtered workspace copy (`.env` and control files excluded), with `--pull=never`, read-only root filesystem, dropped capabilities and `network=none` by default. Admission, observed start, completion and export are distinct audited facts:

- **Verify the local hash chain** with a nominative operator credential carrying `read_tenant_metadata` (`--credential-file "$AIGUARD_CONFIG/native-local/credential"`, [verify audit procedure](docs/setup/local/README.md#verify-the-audit-with-a-nominative-operator-credential)). [Signed checkpoints and independently anchored rollback checks](docs/setup/audit-signatures/README.md) are separate offline operations.
- **Inspect and export changes** via `agentsandbox broker export` only into a **new** destination outside the original project, with executable bits stripped and the original project never modified automatically ([inspect and export](docs/setup/local/README.md#inspect-and-export-changes)).
- **Inspect, reconcile or stop** an active or interrupted session via the owned control plane and `agentsandbox broker status` / `broker cancel` without reusing a consumed start claim or deleting volumes to hide unknown states ([reconcile](docs/setup/local/README.md#reconcile-the-recorded-worker) · [stop and restart](docs/setup/local/README.md#stop-preserve-data-and-restart)).

## Choose identity, AI and deployment

Use the [configuration index](docs/setup/README.md) for file consumers, public examples and combinations. Identity, provider authentication, decision engine and network permissions are independent choices.

| Need | Guide |
|---|---|
| Docker/Podman, custom configuration, first session and recovery | [Local workstation](docs/setup/local/README.md) |
| Diagnose a configuration before launch | [Operator diagnostics](docs/setup/diagnostics/README.md) |
| Codex / Claude Code, subscription or API | [AI providers](docs/setup/providers/README.md) |
| Named local accounts without an IdP | [Local identity](docs/setup/identity/README.md) |
| ai-guard Web/CLI SSO and an opt-in local Keycloak DEMO | [SSO setup](docs/setup/sso/README.md) · [Keycloak provider](docs/setup/keycloak/README.md) |
| Small local decision model and verified TLS | [Local AI](docs/setup/local-ai/README.md) · [TLS](docs/setup/local-ai/TLS.md) |
| Managed tenants, private CAs, internal inference and cloud requirements | [Enterprise configuration](docs/setup/enterprise/README.md) |
| Kubernetes authority and read-only inspection | [Kubernetes](docs/setup/kubernetes/README.md); worker launch remains unavailable |

For Codex CLI / Claude Code preparation, `agentsandbox build` pins exact client versions and `agentsandbox providers init|status|check` validates provider profiles and explicit `--client`, `--auth-mode` and `--client-profile` selection (a subscription request never silently becomes a billed API request; provider sign-in stays separate from ai-guard sign-in). **V1 scope limit:** direct unbrokered `agentsandbox run` was removed in V1, and V1 `owned_execution` broker profiles currently forbid `providers_file`, `managed_clients: true` and `network != None` — live brokered Codex/Claude CLI execution, interactive OAuth subscriptions and managed internal inference remain outside V1 scope (see the [AI providers guide](docs/setup/providers/README.md) and [enterprise guide](docs/setup/enterprise/README.md)).

Examples contain public values only. Create a **new** private configuration file when adapting one, preserve existing credentials and data, and reference secrets by private path. Compose reads env examples through `--env-file`; the Rust CLI does not source dotenv. Never put a credential in argv, Git, screenshots or an exported workspace. Resource allocation records are not CPU-consumption invoices; model advice cannot override mandatory policy, audit or runtime restrictions.

[Operations](docs/operations.md) · [API](docs/api.md) · [Security](docs/security.md) · [Architecture](docs/architecture.md) · [License](LICENSE)

## Contribute

Application code outside the frontend is Rust. See [AGENTS.md](AGENTS.md) for architecture, coding rules and targeted verification. Product behavior changes must update the English/French guides and configuration examples in the same change. Auxiliary Keycloak, Qwen and test-CA experiments stay local and ignored; product security and runtime regressions remain in the repository.

Apache-2.0. Vulnerabilities are reported privately through GitHub Security Advisories; see [SECURITY.md](SECURITY.md) ([FR](SECURITY.fr.md)).

## Additional guides

- [End-to-end test guide for isolated stacks, provider runs and Playwright checks (French)](tests/e2e/README.md).
- [Kubernetes V2 runtime: software mechanics, closed product effects and real-cluster qualification plan](docs/setup/kubernetes-runtime/README.md).
- [Release metadata: offline manifest/verify, declared provenance and qualification limits](docs/setup/release/README.md).
- [Install from a GitHub Release](docs/setup/release/install.md).
