# Configure ai-guard

[English](README.md) · [Français](README.fr.md) · [Project](../../README.md)

This manual describes the complete product contract. The implementation and qualification ledger is maintained in [engineering](../engineering/CURRENT_STATE.md). Choose the environment that matches your identity and inference needs; local topology, ai-guard identity and AI-provider authentication are independent settings.

## Installation guides

| Guide | What it configures |
|---|---|
| [Local workstation](local/README.md) | Rust CLI, Docker/Podman, control services, first worker, permissions, workspace/export, data and recovery. |
| [Versions, build identity and manual updates](release/README.md#versions-and-updates) | One product version/build, static CLI/public status, explicit rebuild and update boundaries; no automatic updater. |
| [Trusted local broker](broker/README.md) | Private Registry2, Docker start profile, service/IPC, replay identities, approval, cancellation, recovery and export. |
| [Owned remote broker publisher](federation-broker/README.md) | Proposed `broker_supervision_owned_v2` presence profile: explicit selection, enrollment handoff and pins, private journals, Pending/ACK recovery, retries, rotation, backup and refusal of remote adoption. Not admitted or qualified. |
| [Workload identities and relay](workloads/README.md) | Explicit migrations5→6→7, scoped credentials, broker registry and its separately authorized human view, directed messages, audit budgets and maintenance. Runtime transport remains separate. |
| [AI providers](providers/README.md) | Codex and Claude Code with subscription or API, explicit selection, private credentials and optional Jev. |
| [Named local access](identity/README.md) | Private human account provisioning, explicit resource and broker-registry permissions, authenticated reads, export and recovery without an IdP. |
| [Historical human-source maintenance](human-sources-maintenance/README.md) | Reference for earlier adoption tests. V1 starts with a new database in its native format. [V1 storage decision](../engineering/DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1) |
| [Owned federation control plane](federation-control/README.md) | Proposed `broker_supervision_owned_v2` control side: offline broker identity enrollment, rotation, revocation, resume and status with backup proof, private plan and handoff, the five owned supervision routes, the owned human broker page and closed refusals. Not admitted or qualified. |
| [Unified supervision view](supervision/README.md) | Named dashboard page joining brokers, workers and authorized resources: who sees what, freshness and coverage, search, correlation, refusals, read budget and limits. Candidate component. |
| [ai-guard SSO](sso/README.md) | Fresh local DEMO: own images, inspected identity network, UID1000 volume preparation and normal reopen. Also covers existing/enterprise providers, Web sign-in, foreground CLI and recovery. Complete gateway/Web/CLI interoperability remains unqualified. |
| [Keycloak provider](keycloak/README.md) | Separate local identity-provider project, public Web/CLI clients, PKCE, claims and enterprise IdP preparation. |
| [Local AI](local-ai/README.md) | Pinned small-model image, memory/context limits, internal inference and model replacement. |
| [Enterprise](enterprise/README.md) | Shared control services, tenant boundaries, private CAs, internal inference and operations. |
| [Kubernetes authority and inspection](kubernetes/README.md) | Explicit HTTPS trust and read-only Rust diagnostics for the Docker Desktop target; worker admission remains unavailable. |
| [Signed audit checkpoints](audit-signatures/README.md) | Offline `ai-guard-audit-checkpoint` command: Ed25519 signing key, signed checkpoints of a tenant audit chain, independently held trust anchor, rollback detection, key rotation, proof export and diagnosis. Host-path control only; the Compose volume is not served. |
| [Audit retention](audit-retention/README.md) | Offline `agentsandbox audit-retention`: plan, archive a closed prefix into a new private directory, reclaim its ordinary and human-read events without breaking the chain, verify the live store and every archive end to end, and write verifiable exports; `agentsandbox audit-backup` writes and verifies a backup of a native Store (no restore in V1). Native V1 SQLite format-15 stores through their owned sources, where the capability exists from creation; historical format-13 stores on host paths after `install` with a verified backup. Format 16, MySQL and the Compose volume are not served. Worker lifecycle events are not reclaimed yet. |
| [Operator diagnostics](diagnostics/README.md) | `ai-guard-diagnose`, a read-only report before launch, offline by default: layouts, tenants and capacity plan, credential references by metadata, provider selection, CA bundles, and what was not examined. It opens no file that the inspected files name as a credential, and qualifies nothing. |

Each guide contains prerequisites, configuration, startup, expected endpoints, diagnosis, stopping and data preservation. English/French versions and configuration examples change together when a contract changes.

## Files and consumers

| File | Reader and use |
|---|---|
| `.env.exemple.local` | Compose `--env-file`, base Docker or Podman stack. |
| `.env.exemple.local-rules` | Base stack plus `deploy/docker/compose.jev-rules.example.yaml`, finite Rust decision catalogue without a model service. |
| `.env.exemple.local-keycloak` | Base Compose and the separate Keycloak project. |
| [`.env.exemple.local-keycloak-sso`](../../.env.exemple.local-keycloak-sso) | Separate Keycloak project and standalone `deploy/{docker,podman}/compose.sso.yaml`; select new image tags/projects and the exact inspected external identity network. The explicit setup profile prepares its private volume once. |
| `.env.exemple.local-qwen` | Base Compose and the separate local-AI project. |
| `.env.exemple.local-qwen-tls-volumes` + published `volumes.env` | Fresh-volume TLS model project and gateway override; follow [explicit provisioning](local-ai/TLS.md). |
| `.env.exemple.local-qwen-tls` | Explicit TLS bind alternative on actually supported filesystems; follow [the TLS guide](local-ai/TLS.md). |
| `.env.exemple.local-keycloak-qwen` | Same settings combined; use the separate commands below. |
| `.env.exemple.providers` | Template for a **new private provider input**; follow the provider guide for explicit import. Not a Compose or SSO configuration. |
| `.env.exemple.entreprise` | Base Compose transport and optional Jev override; identities, tenants and inference policies have separate typed configuration. |
| `<config-dir>/providers.json` | Rust provider selection, created/inspected with `providers init/status`; override through `--providers-file`. |
| Private OIDC JSON and its public [examples](sso/README.md#prepare-the-private-gateway-json) | Gateway `--oidc-config`; a separate versioned file, with no environment interpolation. Explicit fresh audit initialization differs from normal reopen. |
| Private local-operator, broker-identity and Jev files | Explicit Rust/control credential references, never global worker environment (legacy shared `runner`/`viewer` tokens are removed in V1). |

The volume profile first requires `model-tls provision`: pass its base file, then the published `volumes.env`, using two `--env-file` options. The public example alone cannot activate it; do not invent selectors. The Rust CLI does not source dotenv. Compose expands `${HOME}` and reads these examples only when `--env-file` names one. Host environment variables may override Compose interpolation; inspect your shell configuration when values differ. CLI flags configure their named component, not every service.

Public examples describe the documented local defaults; required empty selectors must be completed as their guide specifies. To customize, create a new private file with a different name and use that path consistently. Never overwrite an existing `.env`, credential directory or database. A private provider file should be0600; its parent should be0700. Do not `source` a downloaded or project-supplied configuration.

For a new local SSO installation, start with the [fresh DEMO procedure](sso/README.md#prepare-a-fresh-local-demo). Its env example deliberately leaves the identity-network selector empty until inspection; it cannot be started unchanged. Build the current control image containing `setup prepare` and the current realm image, then prepare the new volume through public stdin. No host-owned private OIDC bind or public prebuilt image is required. The older control image beginning `954246…` does not contain this new preparer.

## Combine local contexts

First build ai-guard and initialize the private configuration directory and native Compose volume once with `agentsandbox init` and `agentsandbox up --initialize-new` (default stack name `agentsandbox`, matching `deploy/docker/compose.yaml` and `.env.exemple.local*`) as in the [local guide](local/README.md). A direct `docker compose up` against an uninitialized directory/volume fails closed because `mounted-secrets/native-binding` and `/data/installation` do not exist yet.

Once initialized, reopen or combine the base stack (`-p agentsandbox`) with the separate Keycloak and local-AI projects from the repository root:

```sh
docker compose --env-file .env.exemple.local-keycloak-qwen -p agentsandbox -f deploy/docker/compose.yaml up -d
docker compose --env-file .env.exemple.local-keycloak-qwen -p ai-guard-keycloak -f deploy/keycloak-demo/compose.yaml --profile keycloak-demo-http up --build -d
docker compose --env-file .env.exemple.local-keycloak-qwen -p ai-guard-local-ai -f deploy/local-ai/compose.yaml up --build -d
```

These are three Compose projects with one ai-guard dashboard. Keeping project names explicit preserves separate data and networks. Do not merge their Compose files as overrides. Initial builds acquire public images and the pinned model; prepare them beforehand for offline use.

These legacy commands start the separate projects; they do not enable ai-guard SSO, create human memberships or attach the gateway to the identity network. Use the [dedicated SSO files and preparation](sso/README.md#prepare-a-fresh-local-demo) for a new SSO installation. The real complete gateway/Web/CLI path still needs its own qualification.

| Access | Local default |
|---|---|
| Dashboard | `http://127.0.0.1:4000` |
| Gateway | `http://127.0.0.1:8787` |
| Keycloak issuer | `http://keycloak.ai-guard.test:18080/realms/ai-guard-demo` |
| Local model health | `http://127.0.0.1:18090/health` |
| Local Chat Completions base | `http://127.0.0.1:18090/v1` |

Configure the Keycloak hostname as explained in its guide. Published ports are bound to loopback. The gateway, dashboard and model keep fixed container ports when their host ports change; update CLI gateway URLs and Keycloak's registered Web origin accordingly. Keycloak is different: `AI_GUARD_DEMO_IDP_PORT` changes both its internal and published ports, and the complete issuer must remain identical for browser, CLI and control. Rootless remains the default engine requirement.

## Stop and resume

Use the **same env file, project name and Compose path** for `ps`, `stop`, `start` and `logs`. For example:

```sh
docker compose --env-file .env.exemple.local-keycloak-qwen -p ai-guard-local-ai -f deploy/local-ai/compose.yaml stop
```

Repeat for the projects you intend to stop. Stop active workers through the broker before stopping their control services. `stop` preserves containers and named data volumes; restarting an IdP does not re-import or replace an existing realm. An updated model requires a deliberate image change, not deletion of identity or audit data.

The CLI `up/down` workflow uses its own fixed project/default ports. Use the direct Compose workflow consistently when choosing the configurable examples above; do not mix lifecycle commands for different project names.

## Secrets, TLS and responsibilities

Prepare the private control directory with `init` and create a native V1 installation with `agentsandbox up --initialize-new` (Compose volume) or `human-sources initialize-native` (host path), or prepare a fresh SSO installation with `setup prepare` as its guide specifies; do not initialize over an existing prepared volume. Obtain enterprise identity and AI credentials through the chosen operator/provider flow. A Keycloak administrator is not automatically an ai-guard administrator. Each tenant and permission mapping is administered by the control plane. A model backend may be shared only through distinct authenticated scopes, permissions and quotas.

For local certificate preparation, see [the Rust CA generator](../demo-pki.md). Keep CA private keys in the trusted control environment; clients receive only the appropriate public CA chain. Configure SAN/issuer names consistently and preserve TLS verification. The local HTTP examples use public demonstration accounts and are not enterprise transport settings.

## Additional guides

- [Kubernetes V2 runtime: software mechanics, closed product effects and real-cluster qualification plan](kubernetes-runtime/README.md).
- [Release metadata: offline manifest/verify, declared provenance and qualification limits](release/README.md).
- [Install from a GitHub Release: checksums, BUILD-INFO, SBOM, platform notes, upgrade and rollback](release/install.md).
