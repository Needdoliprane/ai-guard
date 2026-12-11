# ai-guard — Executable Examples & Scenarios

[Français](README.fr.md) · [English](README.md) · [5-minute Quickstart](../docs/quickstart.en.md)

Every scenario under `examples/scenarios/` is self-contained, non-destructive, zero-secret, and runnable in **1 `make` command**.

## User scenarios (`examples/scenarios/`)

| # | Scenario | Run in 1 command | What you will see |
|---|---|---|---|
| 01 | [First run & quickstart](scenarios/01-quickstart-first-run/README.md) | `make example-quickstart` (or `make demo`) | Gateway/Dashboard health, unauthenticated `401`, allowed vs denied/SSRF simulation, cryptographic `verify-audit` |
| 02 | [Egress policy & SSRF blocking](scenarios/02-egress-policy-and-ssrf/README.md) | `make example-egress` | Allowlist preview (`api.github.com:443`), SSRF (`169.254.169.254`) and RFC1918 (`10.0.0.1`) refused fail-closed |
| 03 | [Broker confined worker & safe export](scenarios/03-broker-confined-worker-and-export/README.md) | `make example-broker-export` | Isolated `network=none` copy, diff inspection, export to a brand-new directory with original project untouched |
| 04 | [Persistent long session & kill-switch](scenarios/04-persistent-session-and-killswitch/README.md) | `make example-persistent-session` | Multi-step persistent container, SHA-256 checkpoint, detach/attach, instant kill-switch revocation |
| 05 | [SSO OIDC & multi-tenant isolation](scenarios/05-sso-oidc-multi-tenant/README.md) | `make example-sso` | OIDC discovery + PKCE `S256` verification (`ovtp-ops` or Keycloak DEMO) and strict tenant/role boundaries |
| 06 | [Unleash GuardPort v1.1 (mTLS + HMAC)](scenarios/06-unleash-guardport-mtls/README.md) | `make example-guardport-unleash` | Live Mode 3 GuardPort v1.1: mTLS + HMAC RFC 8785 JCS, `allow`, `deny`, `require_approval`, and live revocation |
| 07 | [Local Kubernetes & Mode 2 AIFM](scenarios/07-kubernetes-local-and-aifm/README.md) | `make example-k8s-aifm` | Live `agentsandbox kubernetes doctor --check-permissions` (`--max-concurrent-attach 100`), Kustomize validation, Mode 2 AIFM check |

## Internal Rust technical examples (`examples/*.rs`)

These Cargo examples are used by engineering/QA recipes and compiled by `cargo test --examples`:

- `examples/mysql_storage_probe.rs` — MySQL 8.4 TLS/mTLS owned storage probe (see [tests/e2e/mysql/README.md](../tests/e2e/mysql/README.md)).
- `examples/supervision_stack.rs` — Multi-broker supervision seed harness for integration tests.
- `examples/third_party_notices.rs` — Permissive license & third-party notices generator/verifier for releases.
