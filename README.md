# ai-guard

[English](README.md) · [Français](README.fr.md)

**Open-source, local-first control plane for running supervised commands and agents in isolated project copies** — with policy authorization, durable per-tenant audit, a unified OVPT dashboard, change inspection, and verified export to a new destination.

Built in **Rust** (gateway, broker, CLI, dashboard server) with an offline-bundled **React 19 + TypeScript + Tailwind CSS v4** UI (100% permissive MIT/ISC/BSD/0BSD runtime dependencies via Vite, zero external CDN). No cloud account or prebuilt public image is required: you build and run everything from source.

```mermaid
flowchart LR
    U["Operator<br/>Local credential or OIDC SSO"] --> D["Rust Dashboard<br/>OVPT UI · :4000"]
    D -->|"Authenticated /api/v1/human/*"| G["Rust Gateway<br/>Policy, RBAC & Audit · :8787"]
    G --> DB[("Per-tenant Store15/16<br/>SQLite or MySQL TLS/mTLS")]
    G -. "Optional decision engine" .-> J["rust-rules · local-openai · TypeSafe Jev"]
    B["Trusted Rust Broker<br/>Full3 supervision"] -->|"Admission & audit"| G
    B -->|"Filtered copy · network=none"| W["Isolated Worker<br/>Docker / Podman"]
    W -->|"Verified export"| E["New Destination<br/>Original untouched"]
```

---

## Quick start (`Makefile`)

After `git pull`, run `make help` to see all ready-to-test targets. Every target checks prerequisites, builds the Rust CLI and frontend/images, initializes a private `0700` directory under `$HOME/.ai-guard-dev`, starts the stack, and prints access URLs, `0600` credential paths (never printed in cleartext), verification commands, and clean stop commands.

| Goal | Command |
|---|---|
| List all targets, options & examples | `make help` |
| Fastest local run (Mode 1 native SQLite Store15 + UI + `rust-rules`) | `make native-local-sqlite PROFILE=debug` |
| Mode 2 AIFM-023 (`/api/v1/installations/*` + UI) / Mode 3 GuardPort v1/v1.1 + mTLS | `make native-local-aifm PROFILE=debug` · `make native-local-guardport PROFILE=debug` |
| Owned broker + managed Codex/Claude API + P1/G05 mediated egress (`network=none`) | `make broker-docker-local ALLOW_ROOTFUL=1` · `make broker-podman-local` · `make broker-allow-session-egress SESSION_ID=<uuid> ALLOW=api.openai.com:443` |
| Full local Docker / Podman rootless + SQLite | `make docker-local-sqlite ALLOW_ROOTFUL=1` · `make podman-local-sqlite` |
| Docker / Podman + `rust-rules` (0 API key, 0 egress) | `make docker-local-sqlite-rules ALLOW_ROOTFUL=1` · `make podman-local-sqlite-rules` |
| Docker / Podman + real TypeSafe Jev (`jev-latest`) | `make docker-local-sqlite-jev ALLOW_ROOTFUL=1 JEV_KEY_FILE=~/.secrets/jev.key` · `make podman-local-sqlite-jev JEV_KEY_FILE=...` |
| Local containerized decision model (Qwen2.5-0.5B, `<= 1 GB` RAM) | `make docker-local-qwen ALLOW_ROOTFUL=1` · `make podman-local-qwen` |
| Local loopback Keycloak OIDC discovery DEMO (Docker / Podman) | `make docker-local-sso ALLOW_ROOTFUL=1` · `make podman-local-sso` |
| Hardened MySQL 8.4 storage (TLSv1.3 / mTLS X.509 — Docker / Podman) | `make docker-local-mysql-tls` · `make docker-local-mysql-mtls` · `make podman-local-mysql-tls` · `make podman-local-mysql-mtls` |
| Kubernetes preflight, inspection, multi-tenant recipe & live NetPol test | `make k8s-preflight` · `make k8s-local-inspect` · `make k8s-local-up` · `make k8s-local-doctor` · `make k8s-local-test-netpol` |
| Inspect active stacks, verify audit chain, or stop cleanly | `make status` · `make verify-audit` · `make down-all` · `make down-k8s-local` |

> Need a guided French walkthrough? See the **[V1 Quickstart](docs/quickstart.md)**.

---

## What V1 delivers — and explicit limits

Production qualification remains open; see [V1 delivery summary](docs/engineering/V1_DELIVERY.md), [implementation status](docs/engineering/CURRENT_STATE.md), [validation register](docs/engineering/VALIDATION.md), and [production gates G01–G12](docs/engineering/PRODUCTION_READINESS.md).

| Area | Delivered in V1 | Explicit V1 limits (not claimed) |
|---|---|---|
| **Identity & RBAC** | Nominative local accounts (`initialize-native`, `up --initialize-new`) and public OIDC Authorization Code + PKCE S256 (Keycloak DEMO 4 accounts, mutualized `ovtp-ops` Keycloak, Entra ID/OIDC contract), supported on both owned SQLite and owned MySQL tenants. Server-side Rust enforcement; legacy shared `runner`/`viewer` keys removed. | CLI token `refresh` is refused in `owned_sources`; third-party enterprise IdP qualification remains open. |
| **Storage & Audit** | Per-tenant SQLite **Store15 / Store16** hash-chained audit, `verify-audit`, on-demand UI integrity check (`GET /api/v1/human/admin/integrity`), offline Ed25519 signed checkpoints, verified backup, offline SQLite retention, and MySQL 8.4 TLS/mTLS owned storage (formats 14/15 with OIDC and event-sourced Kubernetes V2 session ledger on `ai_guard_audit_event`). | MySQL owned storage has no offline backup/retention CLI and remains scoped on UI reads to the served operations (`owned_mysql_maintenance_unavailable` for SQLite-only offline maintenance commands). |
| **Broker, Workers & Export** | Trusted Rust broker (`broker serve --enforcer-full3-new`), filtered workspace copy (`.env` & control files excluded), `--pull=never`, read-only root, dropped caps, `network=none` default, verified export to a **new** destination only, Conversation v2, 100 durable reservations (`G10`). | Direct unbrokered `agentsandbox run` / `worker-*` / `export-workspace` were removed. Physical broker `SIGKILL` recovery matrices and multi-broker federation are outside V1. |
| **Decision Engines & AI** | Three explicit selectable engines without silent fallback: `rust-rules` (deterministic), `local-openai` (containerized `<= 4B`, `<= 1 GB` RAM), and `typesafe` (real TypeSafe Jev). Pinned Codex/Claude image build, `providers init/status/check`, and `owned_execution` batch launches (`managed_clients` + `providers_file` + `network=none` + `broker_proxy_v1`) qualified E2E for Codex API (`gpt-6-luna`) and Claude Code API (`claude-haiku-5-5`) on Docker & Podman rootless (`make broker-docker-local` / `make broker-podman-local`). | Interactive OAuth subscriptions (maintainer-run), `conversation` (`SendSessionMessage`) + mediated egress, `network: bridge`, `manual_credential_file`, `relay`, and managed internal inference remain closed/open (`G07`). |
| **Unified Dashboard & Egress** | Single OVPT Rust + React 19 / Tailwind CSS v4 / Radix UI / Recharts / Lucide dashboard (offline-bundled via Vite, 100% permissive MIT/ISC/BSD/0BSD runtime deps, zero CDN, strict CSP without `'unsafe-inline'`) with RBAC views (Vue 360°, Supervision, Sessions, Approvals, Journal + UTC Trends, Workers, Brokers, Users, Quotas, Shares, Egress Policies, Configuration + Audit Integrity), `⌘K` palette, Light/Dark themes, SSE live updates, plus mediated P1/G05 batch egress (`broker_proxy_v1` + `egress_resolver` + E1 policies via API, UI, and `agentsandbox broker allow-egress`). | CONNECT remains opaque TCP only, and independent kernel direct-attempt sensing (`direct_attempts_unobserved`) & Kubernetes egress enforcement remain open (`G05`). |
| **Kubernetes** | Explicit HTTPS trust, `kubernetes doctor --check-permissions`, Mode 1 worker CLI (`--runtime kubernetes`, `kubernetes session {run,export,stop,reconcile,status}`, `execution_available: true` only when fail-closed cluster prerequisites pass), 100 concurrent streaming attach slots (configurable `1..=256`, decoupled STDIN backpressure), Supervisor v3 POSIX PTY + `ResizeV3` + mount-root `lost+found` (`AT_SYMLINK_NOFOLLOW`), Mode 2 Warm-Pool cluster-side controller (`kubernetes warm-pool-controller`), and real Pod qualification on Docker Desktop K8s (`ReadWriteOncePod`, PSS `restricted`, NetworkPolicy negative egress probes, durable PVC pod-kill recovery). | Talos Homelab DEV/QA `siderolabs/gvisor` (`runsc`) `RuntimeClass` extension patch (`deploy/kubernetes/homelab/talos-gvisor-patch/`) awaits explicit maintainer approval before cluster application (`warm-pool-controller --check-only` fails closed until present). |
| **Mode 2 AIFM-023 (opt-in)** | Explicitly enabled via `--aifm-config <path>`: installation-scoped machine control plane for hardened Kubernetes `batch/v1` Jobs ([EN](docs/aifm-integration.md) · [FR](docs/aifm-integration.fr.md)). | Disabled by default (uniform opaque `404` with no `Allow` header); never mixed with human routes. |
| **Mode 3 Unleash GuardPort v1/v1.1 (opt-in)** | Explicitly enabled via `--guard-v1-config <path>` (with optional native `--tls-cert`/`--tls-key`/`--mtls-ca-cert`): GuardPort machine facade ([EN](docs/unleash-guard-v1.md) · [FR](docs/unleash-guard-v1.fr.md)). | Disabled by default (uniform opaque `404` with no `Allow` header); never mixed with human or Mode 2 routes. |

---

## Manual CLI workflow

Prerequisites: Git, the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml), and a running Docker or rootless Podman engine with Compose. Rootless mode is required by default; pass `--allow-rootful-runtime` to `doctor`, `build`, and `up` when using Docker Desktop.

### 1. Build and prepare the private config

Keep `$AIGUARD_CONFIG` outside your project and outside this repository checkout.

```sh
cargo build --release --locked
AIGUARD_BIN="$PWD/target/release/agentsandbox"
AIGUARD_DIAGNOSE="$PWD/target/release/ai-guard-diagnose"
AIGUARD_CONFIG="$HOME/.ai-guard"

"$AIGUARD_BIN" init --config-dir "$AIGUARD_CONFIG"
"$AIGUARD_BIN" doctor --runtime docker
"$AIGUARD_BIN" build --runtime docker --source .
```

### 2. Diagnose before launch

```sh
"$AIGUARD_DIAGNOSE" --config-dir "$AIGUARD_CONFIG"
```

The [operator diagnostic](docs/setup/diagnostics/README.md) runs read-only and offline by default: it launches nothing, describes files that the inspected files name as a credential by their metadata, flags any file opened before identifying its role, and lists what was not checked (add `--json` for structured output).

### 3. Initialize, start and open the dashboard

First start on an empty volume requires `--initialize-new` with the initial nominative operator:

```sh
# First start (creates Store15 and private operator credential at $AIGUARD_CONFIG/native-local/credential):
"$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_CONFIG" \
  --initialize-new --initial-operator-name "Alice" --initial-operator-organization "local-org"

# Subsequent restarts:
"$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_CONFIG"
"$AIGUARD_BIN" healthcheck --url http://127.0.0.1:8787/healthz --url http://127.0.0.1:4000/healthz
```

Open **`http://127.0.0.1:4000`** and sign in with the `0600` credential written to `$AIGUARD_CONFIG/native-local/credential` (or via OIDC SSO if configured). For a second concurrent stack, pass distinct `--stack-name`, `--gateway-port`, `--dashboard-port`, and `--config-dir` ([named stacks](docs/setup/local/README.md#named-stack) · [inspect a CLI stack](docs/setup/local/README.md#cli-up-stack) · [prepared-source procedure](docs/setup/local/README.md#prepared-source)).

### 4. Run, verify audit and export

- **Enroll a broker & run a session:** follow the [session control guide](docs/setup/session-control/README.md) and [trusted broker guide](docs/setup/broker/README.md#configure-an-owned-execution-profile) (`broker serve --enforcer-full3-new <role>`).
- **Verify the audit chain:** run `agentsandbox verify-audit --gateway http://127.0.0.1:8787 --credential-file "$AIGUARD_CONFIG/native-local/credential"` ([procedure](docs/setup/local/README.md#verify-the-audit-with-a-nominative-operator-credential)) or sign/anchor checkpoints offline ([audit signatures](docs/setup/audit-signatures/README.md)).
- **Export changes safely:** use `agentsandbox broker export` into a **new** directory outside the original project; executable bits are stripped and the original project is never rewritten ([inspect & export](docs/setup/local/README.md#inspect-and-export-changes)).
- **Reconcile or stop cleanly:** use `agentsandbox broker status` / `broker cancel` and `agentsandbox down` without deleting volumes ([reconcile](docs/setup/local/README.md#reconcile-the-recorded-worker) · [stop & restart](docs/setup/local/README.md#stop-preserve-data-and-restart)).

> **Security rules of thumb:** Examples contain public values only — copy into a new private `0600` file under a `0700` directory before editing. Compose reads env files only via `--env-file`; the Rust CLI never sources `.env`. Never put secrets in argv, Git, screenshots, or exported workspaces. Resource allocations remain `billable=false`, and model advice never overrides mandatory policy, audit, or runtime denials.

---

## Documentation map

Browse the full [setup manual index](docs/setup/README.md) for file consumers and multi-stack combinations.

| Category | Guides |
|---|---|
| **Start & Run** | [V1 Quickstart (FR)](docs/quickstart.md) · [Local workstation](docs/setup/local/README.md) · [Trusted broker](docs/setup/broker/README.md) · [Session control](docs/setup/session-control/README.md) · [Operator diagnostics](docs/setup/diagnostics/README.md) |
| **Identity & Access** | [Local identity](docs/setup/identity/README.md) · [SSO setup](docs/setup/sso/README.md) · [Keycloak DEMO](docs/setup/keycloak/README.md) · [Unified supervision](docs/setup/supervision/README.md) · [Identity contract (FR)](docs/sso.md) |
| **AI & Decision Engines** | [AI providers (Codex / Claude)](docs/setup/providers/README.md) · [Local AI (Qwen)](docs/setup/local-ai/README.md) · [Local AI TLS](docs/setup/local-ai/TLS.md) |
| **Audit, Enterprise & K8s** | [Audit signatures](docs/setup/audit-signatures/README.md) · [Audit retention](docs/setup/audit-retention/README.md) · [Enterprise](docs/setup/enterprise/README.md) · [Kubernetes](docs/setup/kubernetes/README.md) · [Kubernetes V2 runtime](docs/setup/kubernetes-runtime/README.md) · [Mode 2 AIFM-023](docs/aifm-integration.md) · [Mode 3 GuardPort v1](docs/unleash-guard-v1.md) |
| **Reference & Release** | [Architecture](docs/architecture.md) · [Security](docs/security.md) · [API](docs/api.md) · [Operations](docs/operations.md) · [UI direction](docs/ui.md) · [Release metadata](docs/setup/release/README.md) · [Install from GitHub Release](docs/setup/release/install.md) · [E2E recipes (FR)](tests/e2e/README.md) |

---

## Contribute & security

- **Contributing:** Application code outside `front/` is Rust. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Product changes update English/French docs and examples together.
- **Security:** Report vulnerabilities privately via GitHub Security Advisories — see [SECURITY.md](SECURITY.md) ([FR](SECURITY.fr.md)).
- **License:** [Apache-2.0](LICENSE).
