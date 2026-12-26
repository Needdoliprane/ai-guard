# ai-guard

[English](README.md) · [Français](README.fr.md) · [5-min Quickstart](docs/quickstart.en.md) · [7 Executable Scenarios](examples/README.md)

**Open-source, local-first control plane for running supervised commands and AI agents in isolated project copies** — with policy authorization, P1/G05 egress filtering, cryptographic hash-chained per-tenant audit, a unified OVPT dashboard, and verified export to a brand-new destination.

Built in **Rust** (gateway, broker, CLI, dashboard server) with an offline-bundled **React 19 + TypeScript + Tailwind CSS v4** UI (zero external CDN, 100% permissive runtime licenses). No cloud account or prebuilt public image is required.

---

## Start in 3 commands (5 minutes)

```sh
git clone https://github.com/ovpt-production/ai-guard.git && cd ai-guard
make doctor       # Checks Rust, Node, Docker/Podman, OpenSSL 3, and free ports
make quickstart   # Initializes 0700 state, starts local stack + verify-audit smoke test
make demo         # Allowed action + SSRF 169.254.169.254 blocked + cryptographic audit check
```

Stop cleanly while keeping your data and audit log: `make down`.  
Want an illustrated step-by-step walkthrough with expected outputs? Read **[docs/quickstart.en.md](docs/quickstart.en.md)** ([FR](docs/quickstart.md)).

### Dashboard Preview

The decision total uses telemetry for the selected period or a complete activity log for that period. Without either source the breakdown shows “Unavailable”. The activity chart and latency card show their own time window, up to seven days.

<details>
<summary>Reading the charts and counts</summary>

- In the Activity Log, changing the period clears the chart until the selected period loads.
- If an older page is unavailable, the Activity Log reports the error and keeps your position. Choose **Load older** to retry.
- Beyond 1,000 events, **Load older** moves the window back and pauses live updates. If new arrivals have already displaced rows, the older page opens a separate window. **Return to newest** reloads the start of the Activity Log.
- Refreshing the Activity Log starts a new list. A late reply to **Load older** can no longer change its rows or the position of the next page.
- If the activity chart is unavailable, choose **Retry** to reload that period without reloading the event list. The button keeps focus while loading. When the chart returns, it receives focus if you stayed on the button.
- If the Activity Log list is unavailable, choose **Retry**. The empty selection message appears only after a successful read.
- The Activity Log bars include events with no recorded outcome under “Unspecified”.
- The Activity Log counts matching rows among the events already loaded. Choose **Load older** even when a filter currently matches no rows. CSV and Markdown include the matching rows in table order.
- If a workspace filter has no matches after a refresh, choose **All** to clear that filter. The search text and decision filter stay in place.
- If the list in **Quotas & Usage** fails to load, choose **Retry**. An empty list means the read succeeded.
- If a quota or allocation read fails without a message, the view shows **Unavailable** and offers **Retry**.
- The quota and the allocation page each display their own last confirmed read time, even when the page is empty.
- Retrying a failed read while a quota or allocation reload is already running ignores the duplicate click and leaves the ongoing read running.
- When a refresh times out, the last nonempty page keeps its read time and shows a warning if the quota was read or also timed out. A different quota error clears the rows. Choose **Retry** to update the page. Leaving this view clears the rows.
- Choose 1, 10, 25 or 50 allocations per page. Changing the size returns to the first page. Reopening this view reloads the last page you reached in this context.
- Durations retain fractional seconds. Small reservations use MiB or bytes. Positive allocations under 0.1 GiB·s display as “< 0.1 GiB·s”.
- Quota gauges show tenths of a percent. A dash means the maximum is zero. A positive ratio below 0.1% appears as “< 0.1%”.
- Day labels such as “yesterday” match the local date in the tooltip.
- Resource counts follow the selected language, including “1 session” and “1 agent”.
- The local Activity Log breakdown counts up to 25 of the newest matching rows, including unspecified decisions. CSV and Markdown include all matching rows already loaded.
- The Markdown report names the active workspace, decision and search filters in the selected language. Decision labels match the exported rows.
- Each latency point represents a measurement, including zero. A gap means there was no measurement in that interval.
</details>

| Local Overview | Egress Wizard & Anti-SSRF Simulation | Action Simulator |
|---|---|---|
| ![Local Overview](docs/evidence/v2-ux-2026-12-09/01-local-compose-overview-desktop.png) | ![Egress Wizard & Simulation](docs/evidence/v2-ux-2026-12-09/02-egress-wizard-simulate-ai-desktop.png) | ![Action Simulator](docs/evidence/v2-ux-2026-12-09/03-action-simulator-modal-desktop.png) |

---

## Which mode should I choose?

Run `make help` anytime for a single-screen overview. On macOS Docker Desktop, `ALLOW_ROOTFUL=1` and a local `CARGO_TARGET_DIR` (on SMB volumes) are auto-detected.

| Your goal | Command | What it starts |
|---|---|---|
| **Try solo in < 5 min** | `make quickstart` (or `make up-native`) | Mode 1 local SQLite + Dashboard `http://127.0.0.1:4000` + smoke test |
| **Recommended containerized stack** | `make up` | Docker SQLite Store15 + Gateway + Dashboard (`make help-advanced` for Podman) |
| **Team with OIDC SSO** | `make up-sso` | Auto-detects `ovtp-ops` Keycloak, otherwise launches local Keycloak DEMO (PKCE `S256`) |
| **Run confined AI agents (Codex / Claude)** | `make up-broker` | Owned broker + `network=none` workers + P1/G05 mediated egress |
| **Drive Unleash (GuardPort v1.1 mTLS)** | `make up-guardport` | Mode 3 GuardPort v1.1 + TLS 1.3 / mTLS + HMAC RFC 8785 JCS |
| **Integrate AIFM-023** | `make up-aifm` | Mode 2 `/api/v1/installations/*` + Dashboard |
| **Enterprise MySQL 8.4 storage** | `make up-mysql` (`MYSQL_MODE=tls\|mtls`) | Starts the hardened MySQL 8.4 TLSv1.3 / mTLS fixture (owned preparation & gateway opening: [MySQL guide](tests/e2e/mysql/README.md)) |
| **Deploy & qualify on Kubernetes** | `make up-k8s` | Local Kubernetes recipe (`docker-desktop`) + `kubernetes doctor --check-permissions` |

In Mode 2, open the [workspace UI](docs/engineering/PERSISTENT_WORKSPACES_V1.md) at the returned `ui_base_path` after ticket exchange. The gateway adds a trailing slash for HTML navigation so relative assets stay inside the workspace.

> **7 runnable scenarios in 1 command** (`make examples`):  
> `make example-quickstart` · `make example-egress` · `make example-broker-export` · `make example-persistent-session` · `make example-sso` · `make example-guardport-unleash` · `make example-k8s-aifm` — see [examples/README.md](examples/README.md).

---

## Architecture at a glance

```mermaid
flowchart LR
    U["Operator<br/>0600 local token or OIDC SSO"] --> D["Rust Dashboard<br/>OVPT UI · :4000"]
    D -->|"Authenticated /api/v1/human/*"| G["Rust Gateway<br/>Policy, RBAC & Audit · :8787"]
    G --> DB[("Per-tenant Store15/16<br/>SQLite or MySQL TLS/mTLS")]
    G -. "Decision engine" .-> J["rust-rules · local-openai · TypeSafe Jev"]
    B["Trusted Rust Broker<br/>Full3 supervision"] -->|"Admission & audit before effect"| G
    B -->|"Filtered copy · network=none"| W["Confined Worker<br/>Docker · Podman · Kubernetes"]
    W -->|"Verified export"| E["New Destination<br/>Original untouched"]
```

---

## Practical user guides

- **[5-minute Quickstart](docs/quickstart.en.md)** ([FR](docs/quickstart.md)) — From `git clone` to first verified audit + Top 10 frequent issues.
- **[Choosing your deployment (FR)](docs/guides/choosing-your-deployment.md)** — Native vs Docker vs Podman vs MySQL vs Kubernetes comparison.
- **[`.env.exemple.*` profiles explained (FR)](docs/guides/env-profiles-explained.md)** — Which template to pick for each scenario.
- **[Troubleshooting FAQ (FR)](docs/guides/troubleshooting.md)** — Busy ports, macOS `ALLOW_ROOTFUL`, LibreSSL vs OpenSSL 3, SMB, browser CA, `verify-audit`.
- **[Plain-language glossary (FR)](docs/guides/glossary.md)** — Gateway, Broker, GuardPort, Egress P1/G05, Store15/16, Modes 1/2/3, Persistent session, Kill-switch.

---

## What V1 delivers — and explicit limits

Production qualification remains open (`v0.0.1`, `0` Git tags); see [V1 delivery summary](docs/engineering/V1_DELIVERY.md), [implementation status](docs/engineering/CURRENT_STATE.md), [validation register](docs/engineering/VALIDATION.md), and [production gates G01–G12](docs/engineering/PRODUCTION_READINESS.md).

| Area | Delivered in V1 | Explicit V1 limits (not claimed) |
|---|---|---|
| **Identity & RBAC** | Nominative local accounts (`initialize-native`, `up --initialize-new`) and public OIDC Authorization Code + PKCE S256 (Keycloak DEMO 4 accounts, mutualized `ovtp-ops` Keycloak, Entra ID/OIDC contract), supported on both owned SQLite and owned MySQL tenants. Server-side Rust enforcement; legacy shared `runner`/`viewer` keys removed. | CLI token `refresh` is refused in `owned_sources`; third-party enterprise IdP qualification remains open. |
| **Storage & Audit** | Per-tenant SQLite **Store15 / Store16** hash-chained audit, `verify-audit`, on-demand UI integrity check (`GET /api/v1/human/admin/integrity`), offline Ed25519 signed checkpoints, verified backup, offline SQLite retention, and MySQL 8.4 TLS/mTLS owned storage (formats 14/15 with OIDC and event-sourced Kubernetes V2 session ledger on `ai_guard_audit_event`). | MySQL owned storage has no offline backup/retention CLI and remains scoped on UI reads to the served operations (`owned_mysql_maintenance_unavailable` for SQLite-only offline maintenance commands). |
| **Broker, Workers & Export** | Trusted Rust broker (`broker serve --enforcer-full3-new`, production registry loader requires `version: 2` + `owned_execution: true` and refuses legacy `v1`/`runner_token_file`), filtered workspace copy (`.env` & control files excluded), `--pull=never`, read-only root, dropped caps, `network=none` default, verified export to a **new** destination only, Conversation v2, persistent long sessions (`persistent-session`), 100 durable reservations (`G10`). | Direct unbrokered `worker-*` / `export-workspace` were removed. Physical broker `SIGKILL` recovery matrices and multi-broker federation are outside V1. |
| **Decision Engines & AI** | Three explicit selectable engines without silent fallback: `rust-rules` (deterministic), `local-openai` (containerized `<= 4B`, `<= 1 GB` RAM), and `typesafe` (real TypeSafe Jev). Pinned Codex/Claude image build, `providers init/status/check`, and `owned_execution` batch launches qualified E2E for Codex API (`gpt-6-luna`) and Claude Code API (`claude-haiku-5-5`) on Docker & Podman rootless. | Interactive OAuth subscriptions (maintainer-run), `conversation` + mediated egress, `network: bridge`, `manual_credential_file`, `relay`, and managed internal inference remain closed/open (`G07`). |
| **Unified Dashboard & Egress** | Single OVPT Rust + React 19 / Tailwind CSS v4 / Radix UI / Recharts / Lucide dashboard (offline-bundled, zero CDN, strict CSP) with RBAC views, `⌘K` palette, Light/Dark themes, SSE live updates, action/egress simulator, plus mediated P1/G05 batch egress (`broker_proxy_v1` + `egress_resolver` + E1 policies; `revoke_requested` distinguished from `revoked`, observed `tcp` transport). | CONNECT remains opaque TCP only, and independent kernel direct-attempt sensing (`direct_attempts_unobserved`) remains open (`G05`). |
| **Kubernetes** | Explicit HTTPS trust, `kubernetes doctor --check-permissions`, Mode 1 worker CLI (`--runtime kubernetes`, `kubernetes session {run,export,stop,reconcile,status}`, verified `runtimeClassName` applied to `PodSpec`, `execution_available: true` only when fail-closed cluster prerequisites pass), 100 concurrent streaming attach slots (`1..=256`, decoupled STDIN backpressure), Supervisor v3 POSIX PTY + live stdin/`ResizeV3` + mount-root `lost+found` (`AT_SYMLINK_NOFOLLOW`), Mode 2 Warm-Pool cluster-side reconciler (`kubernetes warm-pool-controller`), and real Pod qualification on Docker Desktop K8s (`ReadWriteOncePod`, PSS `restricted`, additive NetworkPolicy verification, durable PVC pod-kill recovery). | Talos Homelab DEV/QA `siderolabs/gvisor` (`runsc`) `RuntimeClass` extension patch (`deploy/kubernetes/homelab/talos-gvisor-patch/`) awaits explicit maintainer approval before cluster application (`warm-pool-controller --check-only` fails closed until present); 100 simultaneously active workers remains an open V1 sizing limit. |
| **Mode 2 AIFM-023 (opt-in)** | Explicitly enabled via `--aifm-config <path>`: installation-scoped machine control plane (35 endpoints / 29 path templates: core `AIFM-023`, `ADR 0011` suspend/resume, warm-pool, paginated browser egress permits, and `aifm.persistent-workspace.v1` + Zero-Trust UI proxy, companion SQLite v2 fail-closed) ([EN](docs/aifm-integration.md) · [FR](docs/aifm-integration.fr.md)). | Disabled by default (uniform opaque `404` with no `Allow` header); never mixed with human routes. |
| **Mode 3 Unleash GuardPort v1/v1.1 (opt-in)** | Explicitly enabled via `--guard-v1-config <path>` (with optional native `--tls-cert`/`--tls-key`/`--mtls-ca-cert`): GuardPort machine facade ([EN](docs/unleash-guard-v1.md) · [FR](docs/unleash-guard-v1.fr.md)). | Disabled by default (uniform opaque `404` with no `Allow` header); never mixed with human or Mode 2 routes. |

The [homelab DEV and QA overlays](deploy/kubernetes/homelab/README.md) enable both modes on `gateway-mtls.ai-guard.svc.cluster.local:8443`, while the isolated airgap overlays (`homelab-dev-airgap`, `homelab-qa-airgap`) deploy Stack 2 into `ai-guard-airgap` with strict mTLS against the local OpenAI-compatible inference service and zero Internet egress; additive QA public-demo overlays (`qa-demo`, `homelab-qa-airgap-demo`) extend them for `ai-guard.{cloud,airgap}.demo.ovpt.ai` (`ovtp-demo-identity-config`, public PKCE) while leaving internal `*.qa.k8s.home.arpa` routes intact. The control-plane image (`images/control.Dockerfile`) uses a zero-shell `gcr.io/distroless/cc-debian13:nonroot` runtime paired with native `agentsandbox container-init` init containers, `preStop.sleep`, Cilium L7 `toFQDNs` / `egressDeny: [world]` policies, and `runtimeClassName: gvisor` on stateless services (`ingress`, `dashboard`, `ai-guard-web-egress`, `warm-pool-controller`), while `images/worker.Dockerfile` and `images/unleash-worker.Dockerfile` remain documented confined-worker exceptions. Check durable storage and provision the private configurations for `--aifm-config` and `--guard-v1-config` before replacing a gateway.

---

## Operator diagnostics & security rules

The [operator diagnostic](docs/setup/diagnostics/README.md) runs read-only and offline by default: it launches nothing, describes files that the inspected files name as a credential by their metadata, flags any file opened before identifying its role, and lists what was not checked (add `--json` for structured output).

> **Security rules of thumb:** Examples contain public values only — copy into a new private `0600` file under a `0700` directory before editing. Compose reads env files only via `--env-file`; the Rust CLI never sources `.env`. Never put secrets in argv, Git, screenshots, or exported workspaces.

---

## Documentation map

Browse the full [setup manual index](docs/setup/README.md) and [executable scenarios catalog](examples/README.md).

| Category | Guides |
|---|---|
| **Start & Run** | [5-min Quickstart](docs/quickstart.en.md) · [Quickstart (FR)](docs/quickstart.md) · [Choosing deployment](docs/guides/choosing-your-deployment.md) · [Env profiles](docs/guides/env-profiles-explained.md) · [Troubleshooting](docs/guides/troubleshooting.md) · [Glossary](docs/guides/glossary.md) · [Local workstation](docs/setup/local/README.md) · [Trusted broker](docs/setup/broker/README.md) · [Session control](docs/setup/session-control/README.md) · [Operator diagnostics](docs/setup/diagnostics/README.md) |
| **Identity & Access** | [Local identity](docs/setup/identity/README.md) · [SSO setup](docs/setup/sso/README.md) · [Keycloak DEMO](docs/setup/keycloak/README.md) · [Unified supervision](docs/setup/supervision/README.md) · [Identity contract (FR)](docs/sso.md) |
| **AI & Decision Engines** | [AI providers (Codex / Claude)](docs/setup/providers/README.md) · [Local AI (Qwen)](docs/setup/local-ai/README.md) · [Local AI TLS](docs/setup/local-ai/TLS.md) |
| **Audit, Enterprise & K8s** | [Audit signatures](docs/setup/audit-signatures/README.md) · [Audit retention](docs/setup/audit-retention/README.md) · [Enterprise](docs/setup/enterprise/README.md) · [Kubernetes](docs/setup/kubernetes/README.md) · [OpenBao + ESO secrets](docs/setup/kubernetes/OPENBAO_ESO.md) · [Kubernetes V2/V3 runtime](docs/setup/kubernetes-runtime/README.md) · [Mode 2 AIFM-023](docs/aifm-integration.md) · [Mode 3 GuardPort v1.1](docs/unleash-guard-v1.md) |
| **Reference & Release** | [Architecture](docs/architecture.md) · [Security](docs/security.md) · [API](docs/api.md) · [Operations](docs/operations.md) · [UI direction](docs/ui.md) · [Release metadata](docs/setup/release/README.md) · [Install from GitHub Release](docs/setup/release/install.md) · [E2E recipes (FR)](tests/e2e/README.md) |

---

## Contribute & security

- **Contributing:** Application code outside `front/` is Rust. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Product changes update English/French docs and examples together.
- **Security:** Report vulnerabilities privately via GitHub Security Advisories — see [SECURITY.md](SECURITY.md) ([FR](SECURITY.fr.md)).
- **License:** [Apache-2.0](LICENSE).
- **Automated CVE-Watch:** [`.github/workflows/cve-watch.yml`](.github/workflows/cve-watch.yml) runs via the isolated `CI_RELEASE_RUNS_ON` pool (dedicated `self-hosted`/`nas-release` worker, fallback `ubuntu-24.04`, `CLD-066`) every 6 h (`20 0,6,12,18 * * *` UTC) from [`.github/cve-watch.json`](.github/cve-watch.json). Fork PRs are excluded and never receive secrets (`CVE_BOT_TOKEN`, `DOCKERHUB_*`). [`.github/workflows/cve-auto-tag.yml`](.github/workflows/cve-auto-tag.yml) computes the aligned CalVer `vYY.MM.DD.FIX` candidate and cleans up `sec/cve-watch` without pushing solitary tags.
