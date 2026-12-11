# ai-guard — Executable Examples & Scenarios

[Français](README.fr.md) · [English](README.md) · [5-minute Quickstart](../docs/quickstart.en.md)

`make examples` lists seven commands. Check each guide before running a scenario. Scenarios 05 and 07 return `NOT_RUN` with a nonzero exit code when required services or files are unavailable.

## User scenarios (`examples/scenarios/`)

| # | Scenario | Run in 1 command | What you will see |
|---|---|---|---|
| 01 | [First run & quickstart](scenarios/01-quickstart-first-run/README.md) | `make example-quickstart` (or `make demo`) | Gateway/Dashboard health, unauthenticated `401`, allowed vs denied/SSRF simulation, cryptographic `verify-audit` |
| 02 | [Egress policy & SSRF blocking](scenarios/02-egress-policy-and-ssrf/README.md) | `make example-egress` | Allowlist preview (`api.github.com:443`), SSRF (`169.254.169.254`) and RFC1918 (`10.0.0.1`) refused fail-closed |
| 03 | [Worker copy and export](scenarios/03-broker-confined-worker-and-export/README.md) | `make example-broker-export` | Run a fixture in a container with `network=none`, inspect the export and compare the source `hello.txt` hash. No broker is involved. |
| 04 | [Persistent long session & kill-switch](scenarios/04-persistent-session-and-killswitch/README.md) | `make example-persistent-session` | Multi-step persistent container, SHA-256 checkpoint, detach/attach, instant kill-switch revocation |
| 05 | [OIDC discovery](scenarios/05-sso-oidc-multi-tenant/README.md) | `make example-sso` | Check the issuer, advertised PKCE `S256` and unauthenticated responses. This does not sign in users or test tenant isolation. |
| 06 | [Unleash GuardPort v1.1 (mTLS + HMAC)](scenarios/06-unleash-guardport-mtls/README.md) | `make example-guardport-unleash` | Live Mode 3 GuardPort v1.1: mTLS + HMAC RFC 8785 JCS, `allow`, `deny`, `require_approval`, and live revocation |
| 07 | [Kubernetes preflight](scenarios/07-kubernetes-local-and-aifm/README.md) | `make example-k8s-aifm` | Render two Kustomize overlays, parse the sample AIFM JSON and run `agentsandbox kubernetes doctor --check-permissions`. No Pods are launched. |

## Internal Rust technical examples (`examples/*.rs`)

These Cargo examples are used by engineering/QA recipes and compiled by `cargo test --examples`:

- `examples/mysql_storage_probe.rs` — MySQL 8.4 TLS/mTLS owned storage probe (see [tests/e2e/mysql/README.md](../tests/e2e/mysql/README.md)).
- `examples/supervision_stack.rs` — Multi-broker supervision seed harness for integration tests.
- `examples/third_party_notices.rs` — Permissive license & third-party notices generator/verifier for releases.
