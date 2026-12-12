# Configure ai-guard

[English](README.md) · [Français](README.fr.md) · [Project](../../README.md)

This manual indexes every configuration guide, public example, and multi-stack recipe. Local topology, ai-guard identity, decision engine, and AI provider authentication are independent choices. For delivery status and qualification proof, see [V1 delivery summary](../engineering/V1_DELIVERY.md) and [implementation status](../engineering/CURRENT_STATE.md).

> **Fast local testing:** the root [Makefile](../../Makefile) provides ready-to-run targets (`make help`, `make native-local-sqlite`, `make docker-local-sqlite ALLOW_ROOTFUL=1`, `make podman-local-sqlite`, `make docker-local-sso ALLOW_ROOTFUL=1`, `make docker-local-qwen ALLOW_ROOTFUL=1`, `make docker-local-mysql-tls`, `make k8s-preflight`) that check prerequisites, build, start isolated stacks under `$HOME/.ai-guard-dev`, and print access details.

---

## Guides by journey

### Start & run locally

| Guide | What it configures |
|---|---|
| [Local workstation](local/README.md) | Rust CLI, Docker/Podman, control stack (`init`/`build`/`up`/`down`), first session, workspace/export, data preservation and recovery. |
| [Trusted local broker](broker/README.md) | Private Registry 2, owned Docker execution profile (`broker serve --enforcer-full3-new`), IPC, approvals, cancellation, recovery and verified export. |
| [Session control](session-control/README.md) | Named dashboard workflow: target discovery, preparation, launch, durable receipts, Conversation v2 and controlled stop. |
| [Operator diagnostics](diagnostics/README.md) | Offline read-only pre-launch check (`ai-guard-diagnose`): layouts, tenants, capacity plan, credential metadata, providers and CA bundles. Opens no file that the inspected files name as a credential; qualifies nothing. |

### Identity, access & supervision

| Guide | What it configures |
|---|---|
| [Named local access](identity/README.md) | Offline nominative human accounts, explicit resource & broker-registry permissions, authenticated reads, export and recovery without an IdP. |
| [ai-guard SSO](sso/README.md) | Fresh local OIDC DEMO (`compose.sso.yaml`, own images, inspected identity network, `setup prepare`), plus enterprise OIDC Web/CLI sign-in and recovery. |
| [Keycloak provider](keycloak/README.md) | Separate opt-in local loopback IdP project (`ai-guard-demo` realm, 4 public demo accounts, PKCE S256 clients, claims) and enterprise IdP prep. |
| [Unified supervision view](supervision/README.md) | Named dashboard view joining brokers, workers and authorized resources: visibility, freshness, search, correlation and read budgets. |
| [Workload identities & relay](workloads/README.md) | Explicit migrations 5→6→7, scoped credentials, broker registry, directed relay messages, audit budgets and maintenance. |
| [Owned federation (control & broker)](federation-control/README.md) · [Broker publisher](federation-broker/README.md) | Proposed `broker_supervision_owned_v2` enrollment, rotation, revocation, Pending/ACK presence journals and supervision routes. *Outside V1 qualification.* |
| [Historical human-source maintenance](human-sources-maintenance/README.md) | Reference for earlier adoption tests. V1 starts with a fresh Store15/16 database ([V1 storage decision](../engineering/DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1)). |

### AI & decision engines

| Guide | What it configures |
|---|---|
| [AI providers](providers/README.md) | Pinned Codex CLI / Claude Code image builds, `providers init/status/check`, explicit client/mode selection and TypeSafe Jev setup (plus explicit V1 broker limits). |
| [Local AI](local-ai/README.md) · [TLS](local-ai/TLS.md) | Pinned containerized small decision model (`<= 4B`, `<= 1 GB` RAM), memory/context limits, verified TLS provisioning (`model-tls provision`) and model swap. |

### Audit, retention & release

| Guide | What it configures |
|---|---|
| [Signed audit checkpoints](audit-signatures/README.md) | Offline `ai-guard-audit-checkpoint`: Ed25519 keys, signed tenant chain checkpoints, independent trust anchor, rollback detection and key rotation (host-path stores). |
| [Audit retention & backup](audit-retention/README.md) | Offline `agentsandbox audit-retention` (archive closed prefix, reclaim ordinary/read events while preserving chain) and `audit-backup` on native SQLite Store15 host paths (Store16, MySQL and Compose volume not served). |
| [Versions, build identity & release metadata](release/README.md#versions-and-updates) | Static build/version identity, offline manifest/verify, manual rebuild and update boundaries; no automatic updater. |
| [Install from a GitHub Release](release/install.md) | `SHA256SUMS`, `BUILD-INFO`, CycloneDX SBOM, platform notes, upgrade and rollback. |

### Enterprise & Kubernetes

| Guide | What it configures |
|---|---|
| [Enterprise](enterprise/README.md) | Shared control services, tenant isolation, private CAs, internal inference contract and cloud requirements. |
| [Kubernetes authority & inspection](kubernetes/README.md) | Explicit HTTPS trust and read-only Rust preflight diagnostics for Docker Desktop; Mode 1 worker launch unavailable (`execution_available=false`). |
| [Kubernetes V2 runtime](kubernetes-runtime/README.md) | Software mechanics, closed product effects and real-cluster qualification plan. |

---

## Configuration files & consumers

| File | Consumer & purpose |
|---|---|
| `.env.exemple.local` | Compose `--env-file`: base Docker or Podman stack. |
| `.env.exemple.local-rules` | Base stack + `deploy/docker/compose.jev-rules.example.yaml` (deterministic Rust rules, no model service). |
| `.env.exemple.local-keycloak` | Base Compose + separate Keycloak project. |
| [`.env.exemple.local-keycloak-sso`](../../.env.exemple.local-keycloak-sso) | Standalone `deploy/{docker,podman}/compose.sso.yaml` + Keycloak project; fill the inspected external identity network and run `setup prepare` once. |
| `.env.exemple.local-qwen` | Base Compose + separate local-AI (`Qwen2.5-0.5B`) project. |
| `.env.exemple.local-qwen-tls-volumes` + `volumes.env` | Fresh-volume TLS model stack after `model-tls provision` (pass both `--env-file` flags; see [TLS guide](local-ai/TLS.md)). |
| `.env.exemple.local-qwen-tls` | Explicit bind-mount TLS alternative on supported filesystems ([TLS guide](local-ai/TLS.md)). |
| `.env.exemple.local-keycloak-qwen` | Combined local defaults for the three separate projects below. |
| `.env.exemple.providers` | Template for a **new private `0600` provider input** imported via `providers init`. Not for Compose or SSO. |
| `.env.exemple.entreprise` | Base Compose transport + optional Jev override (identities, tenants and inference use separate typed JSON configs). |
| `<config-dir>/providers.json` | Rust provider selection created/inspected via `providers init/status` (`--providers-file`). |
| Private OIDC JSON ([examples](sso/README.md#prepare-the-private-gateway-json)) | Gateway `--oidc-config` (versioned JSON, no env interpolation). |
| Private operator, broker & Jev credential files | Explicit `0600` paths under a `0700` parent, never worker env (legacy `runner`/`viewer` tokens removed in V1). |

> **Rules:** Public examples contain public values only — copy into a **new** private file before editing and never overwrite existing credentials or databases. Compose reads env files only via `--env-file` (host shell variables can override interpolation); the Rust CLI never sources `.env`.

---

## Combine local Compose stacks

First initialize the base stack (`agentsandbox`) once via `agentsandbox init` and `agentsandbox up --initialize-new --initial-operator-name <name> --initial-operator-organization <org>` ([local guide](local/README.md)) — direct `docker compose up` fails closed on an uninitialized volume.

Once initialized, you can run the base stack alongside the separate Keycloak and local-AI projects from the repository root (keep explicit `-p` project names so data and networks stay separate):

```sh
docker compose --env-file .env.exemple.local-keycloak-qwen -p agentsandbox -f deploy/docker/compose.yaml up -d
docker compose --env-file .env.exemple.local-keycloak-qwen -p ai-guard-keycloak -f deploy/keycloak-demo/compose.yaml --profile keycloak-demo-http up --build -d
docker compose --env-file .env.exemple.local-keycloak-qwen -p ai-guard-local-ai -f deploy/local-ai/compose.yaml up --build -d
```

> These three standalone projects do not automatically wire OIDC SSO or attach the gateway to Keycloak’s identity network. For a full local OIDC DEMO, follow [Prepare a fresh local DEMO](sso/README.md#prepare-a-fresh-local-demo) (or run `make docker-local-sso ALLOW_ROOTFUL=1`).

| Service | Default loopback endpoint |
|---|---|
| Dashboard | `http://127.0.0.1:4000` |
| Gateway | `http://127.0.0.1:8787` |
| Keycloak issuer (after `/etc/hosts` setup) | `http://keycloak.ai-guard.test:18080/realms/ai-guard-demo` |
| Local AI health / OpenAI-compatible base | `http://127.0.0.1:18090/health` · `http://127.0.0.1:18090/v1` |

### Stop, resume & TLS

- **Stop without losing data:** pass the **same `--env-file`, `-p` project name, and `-f` Compose path** to `stop` / `start` / `logs`. Stop active workers through the broker before stopping control services.
- **Local certificates:** use the [Rust CA generator](../demo-pki.md); keep CA private keys inside trusted control and distribute only the public CA chain to clients. A Keycloak realm administrator is never automatically an ai-guard administrator.
