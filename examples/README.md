# ai-guard — Executable Examples & Scenarios

[Français](README.fr.md) · [English](README.md) · [5-minute Quickstart](../docs/quickstart.en.md)

Every scenario under `examples/scenarios/` is self-contained, non-destructive, zero-secret, and runnable in **1 `make` command**.

## User scenarios (`examples/scenarios/`)

| # | Scenario | Run in 1 command | Verified scope & explicit boundary |
|---|---|---|---|
| 01 | [First run & quickstart](scenarios/01-quickstart-first-run/README.md) | `make example-quickstart` (or `make demo`) | Control-plane smoke check: `/healthz`, unauthenticated `401`, two policy simulations (`allow`/`deny`/SSRF preview), and cryptographic `verify-audit` (no worker launched; uses `curl -K -` stdin auth) |
| 02 | [Egress policy & SSRF blocking](scenarios/02-egress-policy-and-ssrf/README.md) | `make example-egress` | Policy simulator checks: allowlist preview (`api.github.com:443`), SSRF (`169.254.169.254`) / RFC1918 (`10.0.0.1`) / loopback blocking, and unknown-host refusal (simulation only, no live worker packet test) |
| 03 | [Broker confined worker & safe export](scenarios/03-broker-confined-worker-and-export/README.md) | `make example-broker-export` | Direct container engine confinement smoke check (`network=none` copy, diff & export to a new directory); full brokered export is tested by Rust E2E (`owned_broker_egress_providers_e2e`) |
| 04 | [Persistent long session & kill-switch](scenarios/04-persistent-session-and-killswitch/README.md) | `make example-persistent-session` | CLI walkthrough of persistent session create, checkpoint, detach/attach, and kill-switch (timing/orphan-absence assertions are proven in `persistent_session` unit/integration tests) |
| 05 | [SSO OIDC & multi-tenant isolation](scenarios/05-sso-oidc-multi-tenant/README.md) | `make example-sso` | OIDC discovery & PKCE `S256` configuration check (`ovtp-ops` or Keycloak DEMO); full browser login & multi-tenant RBAC assertions run in `browser_oidc_native_live.mjs` |
| 06 | [Unleash GuardPort v1.1 (mTLS + HMAC)](scenarios/06-unleash-guardport-mtls/README.md) | `make example-guardport-unleash` | Live loopback Mode 3 GuardPort v1.1 mTLS calls (`allow`, `deny`, live revocation `SUBJECT_REVOKED`, `curl -K -` stdin auth); full JCS/HMAC byte verification & Phase 2 human approval run in `guard_v1_integration` |
| 07 | [Local Kubernetes & Mode 2 AIFM](scenarios/07-kubernetes-local-and-aifm/README.md) | `make example-k8s-aifm` | Kustomize render validation + `kubernetes doctor --check-permissions` (uses `TokenRequest` when configured; launches no Mode 1/Mode 2 Pod) |

## Internal Rust technical examples (`examples/*.rs`)

These Cargo examples are used by engineering/QA recipes and compiled by `cargo test --examples`:

- `examples/mysql_storage_probe.rs` — MySQL 8.4 TLS/mTLS owned storage probe (see [tests/e2e/mysql/README.md](../tests/e2e/mysql/README.md)).
- `examples/supervision_stack.rs` — Multi-broker supervision seed harness for integration tests.
- `examples/third_party_notices.rs` — Permissive license & third-party notices generator/verifier for releases.
