#!/usr/bin/env bash
# Scénario 04 — Session longue persistante, checkpoint SHA-256, isolation & kill-switch
set -euo pipefail

TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/ai-guard-target}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    *) printf '[ERREUR] Option inconnue : %s\n' "$1" >&2; exit 2 ;;
  esac
done

STATE_DIR="$(mktemp -d /private/tmp/ai-guard-ex04.XXXXXX 2>/dev/null || mktemp -d /tmp/ai-guard-ex04.XXXXXX)"
chmod 700 "$STATE_DIR"
SESSION_ID=""
BIN=""
ENGINE_KIND=""
ENGINE_BIN=""

cleanup() {
  if [ -n "$SESSION_ID" ] && [ -n "$BIN" ] && [ -x "$BIN" ] && [ -n "$ENGINE_KIND" ]; then
    "$BIN" persistent-session --state-dir "$STATE_DIR" --trusted-control-local --engine "$ENGINE_KIND" \
      revoke --session-id "$SESSION_ID" --tenant-id tenant-demo-a --actor alice@demo.local --reason "scenario_cleanup" --remove-volume >/dev/null 2>&1 || true
  fi
  rm -rf "$STATE_DIR"
}
trap cleanup EXIT

printf '\n================================================================================\n'
printf '  Scénario 04 — Session longue persistante, checkpoint SHA-256 & kill-switch\n'
printf '================================================================================\n\n'

PREF_ENGINE="${CONTAINER_ENGINE:-auto}"
if [ "$PREF_ENGINE" = "auto" ] || [ "$PREF_ENGINE" = "docker" ]; then
  if command -v docker >/dev/null 2>&1 && python3 -c 'import subprocess; subprocess.run(["docker","info"],timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)' 2>/dev/null; then
    ENGINE_KIND="docker"
    ENGINE_BIN="$(command -v docker)"
  fi
fi
if [ -z "$ENGINE_KIND" ] && { [ "$PREF_ENGINE" = "auto" ] || [ "$PREF_ENGINE" = "podman" ]; }; then
  for p in /opt/podman/bin/podman /opt/homebrew/bin/podman "$(command -v podman 2>/dev/null || true)"; do
    if [ -n "$p" ] && [ -x "$p" ] && python3 -c 'import subprocess,sys; subprocess.run([sys.argv[1],"info"],timeout=4,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)' "$p" 2>/dev/null; then
      ENGINE_KIND="podman"
      ENGINE_BIN="$p"
      export PATH="$(dirname "$p"):$PATH"
      break
    fi
  done
fi
if [ -z "$ENGINE_KIND" ]; then
  printf '[BLOQUÉ] Aucun moteur conteneur joignable (Docker ou Podman) -> ouvrez Docker Desktop ou démarrez podman machine.\n' >&2
  exit 1
fi
printf '[info] Moteur conteneur sélectionné : %s (%s)\n' "$ENGINE_KIND" "$ENGINE_BIN"

WORKER_IMG=""
for img in agentsandbox-worker:local agentsandbox-worker:k8s-qual localhost/agentsandbox-worker:local docker.io/library/alpine:3.21 alpine:3.21; do
  if python3 -c 'import subprocess,sys; subprocess.run([sys.argv[1],"image","inspect",sys.argv[2]],timeout=4,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)' "$ENGINE_BIN" "$img" 2>/dev/null; then WORKER_IMG="$img"; break; fi
done
if [ -z "$WORKER_IMG" ]; then
  printf '[BLOQUÉ] Image worker absente -> lancez `make build-images-docker` (ou `make build-images-podman`).\n' >&2
  exit 1
fi

for b in "${TARGET_DIR}/debug/agentsandbox" "${TARGET_DIR}/release/agentsandbox" "./target/debug/agentsandbox" "./target/release/agentsandbox"; do
  if [ -x "$b" ]; then BIN="$b"; break; fi
done
if [ -z "$BIN" ]; then
  CARGO_TARGET_DIR="$TARGET_DIR" cargo build --locked --offline --bin agentsandbox >/dev/null
  BIN="${TARGET_DIR}/debug/agentsandbox"
fi

PS_ARGS=(persistent-session --state-dir "$STATE_DIR" --trusted-control-local --engine "$ENGINE_KIND")

printf '[1/6] Création d’une session longue persistante (image=%s, network=none)...\n' "$WORKER_IMG"
CREATE_JSON="$("$BIN" "${PS_ARGS[@]}" create \
  --tenant-id tenant-demo-a \
  --owner alice@demo.local \
  --image "$WORKER_IMG" \
  --memory-mb 256 \
  --cpus-millicores 1000 \
  --pids-limit 128 \
  --ttl-secs 300 \
  --idle-timeout-secs 180)"
SESSION_ID="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("session_id") or (d.get("session") or {}).get("session_id"))' "$CREATE_JSON")"
printf '      -> Session créée : %s\n' "$SESSION_ID"

printf '\n[2/6] Exécution de 2 commandes successives avec persistance /workspace...\n'
EXEC1_JSON="$("$BIN" "${PS_ARGS[@]}" exec --session-id "$SESSION_ID" --tenant-id tenant-demo-a --owner alice@demo.local -- /bin/sh -c 'echo "etape-1-ok" > /workspace/etat.txt')"
EXEC2_JSON="$("$BIN" "${PS_ARGS[@]}" exec --session-id "$SESSION_ID" --tenant-id tenant-demo-a --owner alice@demo.local -- /bin/sh -c 'echo "etape-2-ok" >> /workspace/etat.txt && cat /workspace/etat.txt')"
python3 -c '
import json, sys
first, second = map(json.loads, sys.argv[1:])
if first.get("exit_code") != 0 or second.get("exit_code") != 0:
    sys.exit("Une commande du workspace a échoué.")
if second.get("stdout_truncated") is not False or second.get("stdout", "").splitlines() != ["etape-1-ok", "etape-2-ok"]:
    sys.exit("Sortie incomplète ou état du workspace inattendu.")
print("      -> Les deux commandes ont réussi et les deux lignes sont conservées.")
' "$EXEC1_JSON" "$EXEC2_JSON"

printf '\n[3/6] Capture d’un checkpoint SHA-256...\n'
CKPT_JSON="$("$BIN" "${PS_ARGS[@]}" checkpoint --session-id "$SESSION_ID" --tenant-id tenant-demo-a --owner alice@demo.local)"
python3 -c '
import json, sys
d = json.loads(sys.argv[1])
sha = d.get("sha256") or ""
hex_part = sha.removeprefix("sha256:")
if len(hex_part) != 64 or any(c not in "0123456789abcdefABCDEF" for c in hex_part):
    sys.exit("Empreinte SHA-256 du checkpoint invalide.")
print(f"      -> Checkpoint SHA-256 : {sha[:31]}...")
' "$CKPT_JSON"

printf '\n[4/6] Détachement puis réattachement (session conservée vivante)...\n'
"$BIN" "${PS_ARGS[@]}" detach --session-id "$SESSION_ID" --tenant-id tenant-demo-a --owner alice@demo.local >/dev/null
"$BIN" "${PS_ARGS[@]}" attach --session-id "$SESSION_ID" --tenant-id tenant-demo-a --owner alice@demo.local >/dev/null
printf '      -> Detach + Attach : OK\n'

printf '\n[5/6] Test d’isolation inter-tenant (tenant-demo-b tente un exec sur la session de tenant-demo-a)...\n'
if refusal=$("$BIN" "${PS_ARGS[@]}" exec --session-id "$SESSION_ID" --tenant-id tenant-demo-b --owner bob@demo.local -- /bin/echo intrus 2>&1 >/dev/null); then
  printf '[ERREUR] Isolation inter-tenant violée !\n' >&2; exit 1
elif [ "$?" -ne 1 ] || [ "$refusal" != "Error: persistent session \`$SESSION_ID\` not found" ]; then
  printf '[ERREUR] Le refus attendu pour cette session n’a pas été observé.\n' >&2; exit 1
fi
printf '      -> Session introuvable pour le second tenant.\n'

printf '\n[6/6] Révocation demandée (revoke --remove-volume)...\n'
"$BIN" "${PS_ARGS[@]}" revoke --session-id "$SESSION_ID" --tenant-id tenant-demo-a --actor alice@demo.local --reason "demo_kill_switch" --remove-volume >/dev/null
if refusal=$("$BIN" "${PS_ARGS[@]}" exec --session-id "$SESSION_ID" --tenant-id tenant-demo-a --owner alice@demo.local -- /bin/echo apres 2>&1 >/dev/null); then
  printf '[ERREUR] Une session révoquée ne doit plus accepter d’exec !\n' >&2; exit 1
elif [ "$?" -ne 1 ] || [ "$refusal" != "Error: persistent session \`$SESSION_ID\` has been revoked by kill-switch" ]; then
  printf '[ERREUR] La réponse de révocation attendue n’a pas été observée.\n' >&2; exit 1
fi
SESSION_ID=""
printf '      -> La CLI signale une session révoquée. Retrait physique et délai non mesurés.\n'
printf '\n[PASS] Scénario 04 réussi (persistance, reçu de checkpoint et refus attendus de la CLI).\n\n'
