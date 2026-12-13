# ai-guard — Executable Examples & Scenarios

[Français](README.fr.md) · [English](README.md) · [5-minute Quickstart](../docs/quickstart.en.md)

Every scenario under `examples/scenarios/` is self-contained, non-destructive, zero-secret, and runnable in **1 `make` command**.

## User scenarios (`examples/scenarios/`)

| # | Scenario | Run in 1 command | Verified scope & explicit boundary |
|---|---|---|---|
| 01 | [First run & quickstart](scenarios/01-quickstart-first-run/README.md) | `make example-quickstart` (or `make demo`) | Control-plane smoke check: `/healthz`, unauthenticated `401`, two policy simulations (`allow`/`deny`/SSRF preview), and cryptographic `verify-audit` (no worker launched; uses `curl -K -` stdin auth) |
| 02 | [Egress policy & SSRF blocking](scenarios/02-egress-policy-and-ssrf/README.md) | `make example-egress` | Policy simulator checks: allowlist preview (`api.github.com:443`), SSRF (`169.254.169.254`) / RFC1918 (`10.0.0.1`) / loopback blocking, and unknown-host refusal (simulation only, no live worker packet test) |
| 03 | [Broker confined worker & safe export](scenarios/03-broker-confined-worker-and-export/README.md) | `make example-broker-export` | Direct container engine confinement smoke check (`network=none` copy, diff & export to a new directory); full brokered export is tested by Rust E2E (`owned_broker_egress_providers_e2e`) |
| 04 | [Persistent long session & kill-switch](scenarios/04-persistent-session-and-killswitch/README.md) | `make example-persistent-session` | CLI walkthrough verifying both command exit codes, 64-hex checkpoint receipt, detach/attach, and exact CLI refusals after revocation (timing/orphan-absence proven in `persistent_session` tests) |
| 05 | [OIDC discovery & unauthenticated refusal](scenarios/05-sso-oidc-multi-tenant/README.md) | `make example-sso` | Exact OIDC issuer, PKCE `S256` advertisement, and unauthenticated `401` checks (exits `NOT_RUN` when provider/gateway absent; full browser login & multi-tenant RBAC run in `browser_oidc_native_live.mjs`) |
| 06 | [Unleash GuardPort v1.1 (mTLS + HMAC)](scenarios/06-unleash-guardport-mtls/README.md) | `make example-guardport-unleash` | Live loopback Mode 3 GuardPort v1.1 mTLS calls (`allow`, `deny`, live revocation `SUBJECT_REVOKED`, `curl -K -` stdin auth); full JCS/HMAC byte verification & Phase 2 human approval run in `guard_v1_integration` |
| 07 | [Kubernetes preflight & AIFM example](scenarios/07-kubernetes-local-and-aifm/README.md) | `make example-k8s-aifm` | Offline DEV/QA Kustomize renders + AIFM JSON read + `kubernetes doctor --check-permissions` using pre-prepared private files (exits `NOT_RUN` if absent; never extracts kubeconfig credentials; launches no Pods) |

## Internal Rust technical examples (`examples/*.rs`)

These Cargo examples are used by engineering/QA recipes and compiled by `cargo test --examples`:

- `examples/mysql_storage_probe.rs` — MySQL 8.4 TLS/mTLS owned storage probe (see [tests/e2e/mysql/README.md](../tests/e2e/mysql/README.md)).
- `examples/supervision_stack.rs` — Multi-broker supervision seed harness for integration tests.
- `examples/third_party_notices.rs` — Permissive license & third-party notices generator/verifier for releases.
