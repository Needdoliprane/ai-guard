#!/usr/bin/env bash
# Scénario 03 — Conteneur (network=none), diff & export vers destination neuve
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="${SCRIPT_DIR}/sample-project"
TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/ai-guard-target}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    *) printf '[ERREUR] Option inconnue : %s\n' "$1" >&2; exit 2 ;;
  esac
done

WORK_ROOT="$(mktemp -d /private/tmp/ai-guard-ex03.XXXXXX 2>/dev/null || mktemp -d /tmp/ai-guard-ex03.XXXXXX)"
chmod 700 "$WORK_ROOT"
VOL_NAME="aiguard_ex03_$(openssl rand -hex 4 2>/dev/null || date +%s)"
ENGINE_BIN=""
cleanup() {
  if [ -n "$ENGINE_BIN" ]; then
    "$ENGINE_BIN" volume rm -f "$VOL_NAME" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_ROOT"
}
trap cleanup EXIT

printf '\n================================================================================\n'
printf '  Scénario 03 — Conteneur (network=none), diff & export destination neuve\n'
printf '================================================================================\n\n'

PREF_ENGINE="${CONTAINER_ENGINE:-auto}"
if [ "$PREF_ENGINE" = "auto" ] || [ "$PREF_ENGINE" = "docker" ]; then
  if command -v docker >/dev/null 2>&1 && python3 -c 'import subprocess; subprocess.run(["docker","info"],timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)' 2>/dev/null; then
    ENGINE_BIN="$(command -v docker)"
  fi
fi
if [ -z "$ENGINE_BIN" ] && { [ "$PREF_ENGINE" = "auto" ] || [ "$PREF_ENGINE" = "podman" ]; }; then
  for p in /opt/podman/bin/podman /opt/homebrew/bin/podman "$(command -v podman 2>/dev/null || true)"; do
    if [ -n "$p" ] && [ -x "$p" ] && python3 -c 'import subprocess,sys; subprocess.run([sys.argv[1],"info"],timeout=4,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)' "$p" 2>/dev/null; then
      ENGINE_BIN="$p"
      break
    fi
  done
fi
if [ -z "$ENGINE_BIN" ]; then
  printf '[BLOQUÉ] Aucun moteur conteneur joignable (Docker ou Podman) -> ouvrez Docker Desktop ou démarrez podman machine.\n' >&2
  exit 1
fi
printf '[info] Moteur conteneur sélectionné : %s\n' "$ENGINE_BIN"

WORKER_IMG=""
for img in agentsandbox-worker:local agentsandbox-worker:k8s-qual localhost/agentsandbox-worker:local docker.io/library/alpine:3.21 alpine:3.21; do
  if "$ENGINE_BIN" image inspect "$img" >/dev/null 2>&1; then
    WORKER_IMG="$img"
    break
  fi
done
if [ -z "$WORKER_IMG" ]; then
  printf '[BLOQUÉ] Aucune image worker locale trouvée (agentsandbox-worker:local ou alpine:3.21).\n' >&2
  printf '[AIDE]   Construisez-la via : make build-images-docker (ou make build-images-podman)\n' >&2
  exit 1
fi

SHA_BEFORE="$(shasum -a 256 "${SRC_DIR}/hello.txt" 2>/dev/null || sha256sum "${SRC_DIR}/hello.txt")"
printf '[1/4] Copie intégrale de sample-project/ vers un volume de session (%s)...\n' "$VOL_NAME"
"$ENGINE_BIN" volume create "$VOL_NAME" >/dev/null
tar -C "$SRC_DIR" -cf - . | "$ENGINE_BIN" run --rm -i --network=none --user 0:0 \
  -v "${VOL_NAME}:/workspace" "$WORKER_IMG" \
  /bin/sh -eu -c 'tar -C /workspace -xf - && chown -R 1000:1000 /workspace'
printf '      -> Copie isolée prête (source jamais montée dans le worker).\n'

printf '\n[2/4] Exécution dans le conteneur (image=%s, network=none, read-only, cap-drop=ALL, UID 1000)...\n' "$WORKER_IMG"
"$ENGINE_BIN" run --rm \
  --network=none \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --pids-limit=128 \
  --memory=256m \
  --cpus=1 \
  --user 1000:1000 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  -v "${VOL_NAME}:/workspace" \
  "$WORKER_IMG" \
  /bin/sh -eu -c '
    echo "      -> UID=$(id -u) GID=$(id -g)"
    if command -v python3 >/dev/null 2>&1; then
      if python3 -c "import socket; s=socket.socket(); s.settimeout(1); s.connect((\"1.1.1.1\",443))" 2>/dev/null; then
        echo "ERREUR: réseau externe joignable !" >&2; exit 1
      fi
    elif command -v nc >/dev/null 2>&1; then
      if nc -z -w 1 1.1.1.1 443 2>/dev/null; then
        echo "ERREUR: réseau externe joignable !" >&2; exit 1
      fi
    elif command -v wget >/dev/null 2>&1; then
      if wget -q -T 1 -O /dev/null http://1.1.1.1/ 2>/dev/null; then
        echo "ERREUR: réseau externe joignable !" >&2; exit 1
      fi
    else
      echo "[NOT_RUN] Aucun outil de sonde disponible dans le conteneur." >&2
      exit 1
    fi
    echo "      -> Connexion non observée par la sonde ; confinement réseau non qualifié."
    printf "status=traite-par-worker\nmessage=Modification isolee dans la session\n" > /workspace/hello.txt
    echo "artifact-v1" > /workspace/rapport-agent.txt
    echo "      -> Travail terminé dans /workspace uniquement."
  '

printf '\n[3/4] Export vers une destination NEUVE (%s/export-dest) et inspection du diff...\n' "$WORK_ROOT"
EXPORT_DIR="${WORK_ROOT}/export-dest"
mkdir -m 700 "$EXPORT_DIR"
"$ENGINE_BIN" run --rm --network=none --read-only --cap-drop=ALL --user 1000:1000 \
  -v "${VOL_NAME}:/workspace:ro" "$WORKER_IMG" \
  tar -C /workspace -cf - . | tar -C "$EXPORT_DIR" -xf -

printf '      --- Diff entre source protégée et export neuf ---\n'
diff -u "${SRC_DIR}/hello.txt" "${EXPORT_DIR}/hello.txt" || true
printf '      -> Fichier ajouté dans l’export : %s\n' "$(cat "${EXPORT_DIR}/rapport-agent.txt")"

printf '\n[4/4] Vérification de l’empreinte de hello.txt dans le projet source...\n'
SHA_AFTER="$(shasum -a 256 "${SRC_DIR}/hello.txt" 2>/dev/null || sha256sum "${SRC_DIR}/hello.txt")"
if [ "$SHA_BEFORE" != "$SHA_AFTER" ]; then
  printf '[ERREUR] Le fichier source hello.txt a changé !\n' >&2; exit 1
fi
printf '      -> SHA-256 source identique avant/après : %s\n' "${SHA_AFTER%% *}"
printf '\n[PASS] Scénario 03 terminé : export temporaire et empreinte de hello.txt vérifiés.\n\n'
