# 5-Minute Quickstart Guide

[English](quickstart.en.md) · [Français](quickstart.md) · [Home](../README.md) · [7 Scenarios](../examples/README.md)

Get from a cloned repository (with Rust/Node prerequisites installed or pre-cached control image) to a running dashboard and a cryptographically verified audit chain (`verify-audit`) in **around 5 minutes** (measured excluding first cold Rust dependency compilation) on **macOS (Apple Silicon / Intel)** or **Linux (x86_64 / ARM64)**.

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

Open `http://127.0.0.1:4000`, read your private `0600` credential file from the path printed by `make quickstart` (without echoing it into shared logs), and sign in.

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
make test-quick    # Requires live Gateway + Dashboard, then runs scenario 01 + verify-audit (fails closed with NOT_RUN if offline)
make diagnose      # Checks initialized local installations and fails if none exist or any check fails
make examples      # List all 7 runnable scenarios (Egress, Worker, Session, SSO, GuardPort, K8s)
make status        # Readable table of active stacks, URLs, and health
make logs          # Readable logs (optional: SERVICE=gateway)
make down          # Clean stop preserving data & audit (propagates container-engine failures)
```

---

## Top 10 frequent issues

1. **Port `4000` or `8787` already in use** -> `make down` or pass `DASHBOARD_PORT=14009 GATEWAY_PORT=18789`.
2. **Docker daemon stopped** -> open Docker Desktop, or run without containers via `make up-native`.
3. **macOS rootful Docker Desktop** -> handled automatically by `Makefile`; for manual CLI add `--allow-rootful-runtime`.
4. **SMB/external drive `os error 45`** -> handled automatically by `Makefile`, or export `CARGO_TARGET_DIR=/tmp/ai-guard-target`.
5. **macOS LibreSSL `-noenc` error** -> install OpenSSL 3 (`brew install openssl@3`).
6. **Directory permission error** -> keep config directory private (`chmod 0700 ~/.ai-guard-dev`).
7. **`make reset` refuses** -> safety guard: pass `make reset CONFIRM=1`; `reset` also verifies the `.ai-guard-dev-disposable` ownership marker inside `AIGUARD_CONFIG` (`owner=ai-guard-make-dev`), refuses symlinks and unmarked directories, fails closed if `docker compose down -v` fails, and never touches `ovtp-ops`.
8. **Browser TLS warning on local HTTPS SSO** -> trust the public `ca.crt`; never disable TLS verification.
9. **`verify-audit` fails** -> verify the right stack is up (`make status`) on matching `GATEWAY_PORT`.
10. **Not sure which deployment mode fits** -> see [Choosing your deployment](guides/choosing-your-deployment.md) and [Troubleshooting FAQ](guides/troubleshooting.md).
