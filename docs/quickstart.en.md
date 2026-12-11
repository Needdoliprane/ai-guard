# 5-Minute Quickstart Guide

[English](quickstart.en.md) · [Français](quickstart.md) · [Home](../README.md) · [7 Scenarios](../examples/README.md)

Get from `git clone` to a running dashboard and a cryptographically verified audit chain in **under 5 minutes**, on **macOS (Apple Silicon / Intel)** or **Linux (x86_64 / ARM64)**.

---

## Step 1 — Clone and check your workstation (30s)

```sh
git clone https://github.com/Needdoliprane/ai-guard.git
cd ai-guard
make doctor
```

`make doctor` checks Rust (`rust-toolchain.toml`), Node/npm, OpenSSL 3, Docker/Podman daemon status, `kubectl`, free ports (`4000`, `8787`), and `0700` config permissions — and prints exact fix instructions for anything missing.

> **macOS note:** `Makefile` automatically enables `ALLOW_ROOTFUL=1` for Docker Desktop, prefers Homebrew OpenSSL 3 over LibreSSL, and redirects `CARGO_TARGET_DIR=/tmp/ai-guard-target` when running from an SMB/network volume.

---

## Step 2 — Launch the local stack + smoke test (2–3 min)

```sh
make quickstart
```

*(If port `4000` or `8787` is busy, override cleanly: `make quickstart DASHBOARD_PORT=14009 GATEWAY_PORT=18789`.)*

`make quickstart` automatically:
1. Runs `make doctor` and port preflight checks.
2. Initializes a private `0700` state directory (`~/.ai-guard-dev`) with a local nominative operator and a fresh Store15 SQLite database.
3. Starts the **Rust Gateway** and **OVPT Dashboard**.
4. Waits for `/healthz` and runs `agentsandbox verify-audit`.
5. Displays a clean summary box with URLs, the `0600` credential file path (never printed in cleartext), and your next 3 commands.

![OVPT Dashboard Overview](evidence/v2-ux-2026-12-09/01-local-compose-overview-desktop.png)

Open `http://127.0.0.1:4000` or the selected dashboard port. Use the private file identified at startup to fill in **Personal access token**. Keep the token out of commands, logs and screenshots.

---

## Step 3 — Run the guided demo (10s)

```sh
make demo
```

You will see:
- `[1/5]` Gateway & Dashboard `/healthz` (`OK`)
- `[2/5]` Unauthenticated request refused (`HTTP 401`) + nominative authentication
- `[3/5]` Simulated **allowed** action (`/workspace/README.md` -> `ALLOW`)
- `[4/5]` Simulated **denied** actions (`/etc/shadow` & SSRF `169.254.169.254:80` -> `BLOCKED`)
- `[5/5]` Cryptographic SQLite hash-chain check (`verify-audit` -> `valid=true`)

---

## Step 4 — Explore scenarios and stop cleanly

```sh
make test-quick    # Requires a live gateway and dashboard, then runs scenario 01 and verifies the audit
make examples      # List all 7 scenarios and check their prerequisites (Egress, Worker, Session, SSO, GuardPort, K8s)
make status        # Readable table of active stacks, URLs, and health
make logs          # Readable logs (optional: SERVICE=gateway)
make down          # Clean stop preserving data & audit
```

---

## Top 10 frequent issues

1. **Port `4000` or `8787` already in use** -> `make down` or pass `DASHBOARD_PORT=14009 GATEWAY_PORT=18789`.
2. **Docker daemon stopped** -> open Docker Desktop, or run without containers via `make up-native`.
3. **macOS rootful Docker Desktop** -> handled automatically by `Makefile`; for manual CLI add `--allow-rootful-runtime`.
4. **SMB/external drive `os error 45`** -> handled automatically by `Makefile`, or export `CARGO_TARGET_DIR=/tmp/ai-guard-target`.
5. **macOS LibreSSL `-noenc` error** -> install OpenSSL 3 (`brew install openssl@3`).
6. **Directory permission error** -> keep config directory private (`chmod 0700 ~/.ai-guard-dev`).
7. **`make reset` refused** — Check the [disposable containers](#disposable-containers) and both startup variables.
8. **Browser TLS warning on local HTTPS SSO** -> trust the public `ca.crt`; never disable TLS verification.
9. **`verify-audit` fails** -> verify the right stack is up (`make status`) on matching `GATEWAY_PORT`.
10. **Not sure which deployment mode fits** -> see [Choosing your deployment](guides/choosing-your-deployment.md) and [Troubleshooting FAQ](guides/troubleshooting.md).

## Disposable containers

For a new development Docker SQLite stack, choose an unused project name starting with `aig-reset-`. Run the following once from the repository root on a local volume that enforces ownership.

```sh
export AIGUARD_CONFIG="$(pwd -P)/.claude/resettable-docker"
export STACK_DOCKER_SQLITE=aig-reset-local
make docker-local-sqlite RESETTABLE_DOCKER=1
```

With both variables still set, `make reset CONFIRM=1` checks the checkout marker and every container’s labels before stopping and removing those containers. It keeps volumes, data and configuration. Run `make docker-local-sqlite` without the initialization option to restart. A missing marker or a different installation causes a refusal.
