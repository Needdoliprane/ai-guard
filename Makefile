# ai-guard — Makefile orienté prise en main rapide (5 minutes) & 100 % rétrocompatible
# Compatible macOS (Apple Silicon / Intel) et Linux (x86_64 / ARM64)
#
# Invariant architecture (AGENTS.md) : aucune logique métier dans ce Makefile ;
# toutes les opérations délèguent aux binaires Rust (agentsandbox, ai-guard-diagnose,
# ai-guard-audit-checkpoint), Docker/Podman Compose et kubectl.
# Les 54 cibles historiques restent 100 % disponibles via `include mk/stacks.mk`.

.DEFAULT_GOAL := help
SHELL := /bin/sh

# ---------------------------------------------------------------------------
# Détection OS / Architecture / Volume SMB / Docker Desktop (zéro devinette)
# ---------------------------------------------------------------------------
HOST_OS                := $(shell uname -s)
HOST_ARCH              := $(shell uname -m)
IS_SMB_CHECKOUT        := $(shell if [ "$(HOST_OS)" = "Darwin" ] && df -T smbfs "$(CURDIR)" >/dev/null 2>&1; then echo 1; elif [ "$(HOST_OS)" = "Linux" ] && df -T "$(CURDIR)" 2>/dev/null | awk 'NR==2{print $$2}' | grep -Eq 'cifs|smb|nfs'; then echo 1; else echo 0; fi)

ifeq ($(HOST_OS),Darwin)
  HOST_LABEL           := macOS ($(HOST_ARCH))
  DETECTED_CPUS        := $(shell sysctl -n hw.ncpu 2>/dev/null || echo 2)
  # macOS livre /usr/bin/openssl = LibreSSL 3.3 (incompatible -noenc). Préférer OpenSSL 3 Homebrew.
  OPENSSL_BIN          ?= $(shell for p in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl /opt/homebrew/bin/openssl /usr/local/bin/openssl; do [ -x "$$p" ] && echo "$$p" && break; done || command -v openssl || true)
  # Podman Desktop sur macOS installe souvent dans /opt/podman/bin/podman.
  PODMAN_BIN           ?= $(shell for p in /opt/podman/bin/podman /opt/homebrew/bin/podman /usr/local/bin/podman; do [ -x "$$p" ] && echo "$$p" && break; done || command -v podman 2>/dev/null || true)
  PODMAN_ENDPOINT      ?= $(shell if [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then sock=$$("$(PODMAN_BIN)" machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}' 2>/dev/null | head -n 1); home_sock="$(HOME)/.local/share/containers/podman/machine/podman.sock"; if [ -n "$$sock" ] && [ -S "$$sock" ]; then printf 'unix://%s' "$$sock"; elif [ -S "$$home_sock" ]; then printf 'unix://%s' "$$home_sock"; elif [ -n "$$sock" ]; then printf 'unix://%s' "$$sock"; else printf 'unix://%s' "$$home_sock"; fi; fi)
  # Auto-détection Docker Desktop rootful sur macOS (surchargeable avec ALLOW_ROOTFUL=0)
  ALLOW_ROOTFUL        ?= 1
  DOCKER_ROOTFUL_HINT  := Sur macOS (Docker Desktop est rootful), ALLOW_ROOTFUL=1 est activé par défaut (surcharge : ALLOW_ROOTFUL=0)
else ifeq ($(HOST_OS),Linux)
  HOST_LABEL           := Linux ($(HOST_ARCH))
  DETECTED_CPUS        := $(shell nproc 2>/dev/null || echo 2)
  OPENSSL_BIN          ?= $(shell command -v openssl 2>/dev/null || true)
  PODMAN_BIN           ?= $(shell command -v podman 2>/dev/null || true)
  PODMAN_ENDPOINT      ?=
  ALLOW_ROOTFUL        ?= 0
  DOCKER_ROOTFUL_HINT  := Sur Linux, utilisez Docker rootless ou ajoutez ALLOW_ROOTFUL=1 pour un daemon rootful
else
  HOST_LABEL           := $(HOST_OS) ($(HOST_ARCH))
  DETECTED_CPUS        := 2
  OPENSSL_BIN          ?= $(shell command -v openssl 2>/dev/null || true)
  PODMAN_BIN           ?= $(shell command -v podman 2>/dev/null || true)
  PODMAN_ENDPOINT      ?=
  ALLOW_ROOTFUL        ?= 0
  DOCKER_ROOTFUL_HINT  := Ajoutez ALLOW_ROOTFUL=1 si votre moteur de conteneurs n'est pas en mode rootless
endif

# Sur montage SMB/réseau (ex. /Volumes/... sur macOS), rediriger automatiquement target/ vers /tmp local (évite os error 45).
ifeq ($(IS_SMB_CHECKOUT),1)
  CARGO_TARGET_DIR     ?= /tmp/ai-guard-target
else
  CARGO_TARGET_DIR     ?= $(CURDIR)/target
endif
export CARGO_TARGET_DIR

BUILD_JOBS             ?= $(shell n=$(DETECTED_CPUS); if [ "$$n" -gt 4 ] 2>/dev/null; then echo 4; elif [ "$$n" -lt 1 ] 2>/dev/null; then echo 1; else echo "$$n"; fi)
SHA256_CMD             ?= $(shell if command -v sha256sum >/dev/null 2>&1; then echo "sha256sum"; else echo "shasum -a 256"; fi)

ifneq ($(strip $(PODMAN_BIN)),)
  PODMAN_PROGRAM_FLAG  := --runtime-program "$(PODMAN_BIN)"
else
  PODMAN_PROGRAM_FLAG  :=
endif

ifneq ($(strip $(PODMAN_ENDPOINT)),)
  PODMAN_ENDPOINT_FLAG := $(PODMAN_PROGRAM_FLAG) --runtime-endpoint "$(PODMAN_ENDPOINT)"
else
  PODMAN_ENDPOINT_FLAG := $(PODMAN_PROGRAM_FLAG)
endif

# ---------------------------------------------------------------------------
# Paramètres surchargeables (ex: make quickstart GATEWAY_PORT=18789)
# ---------------------------------------------------------------------------
PROFILE                ?= release
QUICKSTART_PROFILE     ?= debug
QUICKSTART_MODE        ?= auto
BIN_DIR                := $(CARGO_TARGET_DIR)/$(PROFILE)
AIGUARD_BIN            := $(BIN_DIR)/agentsandbox
DIAGNOSE_BIN           := $(BIN_DIR)/ai-guard-diagnose

AIGUARD_CONFIG         ?= $(HOME)/.ai-guard-dev
TENANT_ID              ?= tenant-local
OPERATOR_NAME          ?= Local Admin
OPERATOR_ORG           ?= Local Org

GATEWAY_PORT           ?= 8787
DASHBOARD_PORT         ?= 4000
GUARDPORT_PORT         ?= 8443
GUARDPORT_TLS          ?= 1
LOCAL_AI_PORT          ?= 18090
MYSQL_PORT             ?= 13306
MYSQL_MODE             ?= tls
SSO_IDP_HOST           ?= keycloak.ai-guard.test
SSO_IDP_PORT           ?= 18080
K8S_CONTEXT            ?= docker-desktop
K8S_ENABLE_PREFLIGHT_CREATE ?= 0
AIFM_TENANT_ID         ?= 00000001-0000-4000-8000-000000000001
AIFM_INSTALLATION_ID   ?= 00000002-0000-4000-8000-000000000001
SERVICE                ?=
CONFIRM                ?= 0

ifeq ($(ALLOW_ROOTFUL),1)
  ROOTFUL_FLAG := --allow-rootful-runtime
else
  ROOTFUL_FLAG :=
endif

ifeq ($(PROFILE),release)
  CARGO_PROFILE_FLAG := --release
else
  CARGO_PROFILE_FLAG :=
endif

# Noms de projets Compose isolés (zéro collision avec ovtp-ops ni entre piles)
STACK_DOCKER_SQLITE    ?= agentsandbox
STACK_PODMAN_SQLITE    ?= agentsandbox-podman
STACK_DOCKER_SSO       ?= ai-guard-sso-make
STACK_DOCKER_IDP       ?= ai-guard-keycloak-make
STACK_PODMAN_SSO       ?= ai-guard-sso-podman-make
STACK_PODMAN_IDP       ?= ai-guard-keycloak-podman-make
STACK_LOCAL_AI         ?= ai-guard-local-ai
STACK_PODMAN_LOCAL_AI  ?= ai-guard-local-ai-podman
STACK_MYSQL            ?= ai-guard-mysql-make
STACK_PODMAN_MYSQL     ?= ai-guard-mysql-podman-make

# Tags d'images locales
CONTROL_IMAGE          ?= agentsandbox-control:local
SSO_CONTROL_IMAGE      ?= agentsandbox-control:local-sso
SSO_IDP_IMAGE          ?= ai-guard-keycloak-demo:local-sso

# Options Jev / MySQL / Providers / Broker
JEV_URL                ?= https://api.typesafe.ai/v1/systemone
JEV_MODEL              ?= jev-latest
JEV_KEY_FILE           ?=
MYSQL_IMAGE_DIGEST     ?=
CODEX_VERSION          ?=
CLAUDE_CODE_VERSION    ?=
PROVIDER_BUILD_FLAGS   := $(if $(strip $(CODEX_VERSION)),--codex-version "$(CODEX_VERSION)") $(if $(strip $(CLAUDE_CODE_VERSION)),--claude-code-version "$(CLAUDE_CODE_VERSION)")
FORCE_REBUILD          ?= 0
SKIP_IMAGE_BUILD       ?= 0

BROKER_IMAGE           ?= agentsandbox-worker:local
BROKER_ENV_FILE        ?= $(CURDIR)/.env
BROKER_PROXY_PORT      ?= 3128
BROKER_EGRESS_ALLOW    ?= api.openai.com:443,api.anthropic.com:443
BROKER_CODEX_MODEL     ?= gpt-6-luna
BROKER_CLAUDE_MODEL    ?= claude-haiku-5-5
BROKER_TIMEOUT_SECONDS ?= 180
BROKER_SOURCE_DIR      ?=
BROKER_RUNTIME         ?=
SESSION_ID             ?=
ALLOW                  ?= api.openai.com:443

# Répertoires privés (0700) isolés par cible, toujours hors du dépôt Git
CFG_NATIVE_SQLITE      := $(AIGUARD_CONFIG)/native-sqlite
CFG_NATIVE_GUARDPORT   := $(AIGUARD_CONFIG)/native-guardport
CFG_NATIVE_AIFM        := $(AIGUARD_CONFIG)/native-aifm
CFG_BROKER_DOCKER      := $(AIGUARD_CONFIG)/broker-docker
CFG_BROKER_PODMAN      := $(AIGUARD_CONFIG)/broker-podman
CFG_DOCKER_SQLITE      := $(AIGUARD_CONFIG)/docker-sqlite
CFG_PODMAN_SQLITE      := $(AIGUARD_CONFIG)/podman-sqlite
CFG_DOCKER_SSO         := $(AIGUARD_CONFIG)/docker-sso
CFG_PODMAN_SSO         := $(AIGUARD_CONFIG)/podman-sso
CFG_MYSQL              := $(AIGUARD_CONFIG)/mysql-qa
CFG_K8S                := $(AIGUARD_CONFIG)/kubernetes

.PHONY: help help-advanced doctor quickstart \
	up up-native up-sso up-broker up-guardport up-aifm up-mysql up-k8s \
	demo test-quick test-quick-ci examples \
	example-quickstart example-egress example-broker-export example-persistent-session \
	example-sso example-guardport-unleash example-k8s-aifm \
	status logs verify-audit down down-all reset check-ports \
	check-prereqs check-docker check-podman check-k8s \
	build-cli build-front build-images-docker build-images-podman \
	native-local-sqlite native-local-guardport native-local-aifm \
	broker-docker-local broker-podman-local broker-allow-session-egress \
	docker-local-sqlite podman-local-sqlite \
	docker-local-sqlite-rules podman-local-sqlite-rules \
	docker-local-sqlite-jev podman-local-sqlite-jev \
	docker-local-qwen podman-local-qwen \
	docker-local-sso podman-local-sso \
	docker-local-mysql-tls docker-local-mysql-mtls \
	podman-local-mysql-tls podman-local-mysql-mtls \
	k8s-preflight k8s-local-inspect k8s-local-up k8s-local-doctor k8s-local-test-netpol \
	diagnose \
	down-native-local-sqlite down-native-local-guardport down-native-local-aifm \
	down-broker-docker-local down-broker-podman-local \
	down-docker-local-sqlite down-podman-local-sqlite \
	down-docker-local-qwen down-podman-local-qwen \
	down-docker-local-sso down-podman-local-sso \
	down-docker-local-mysql down-podman-local-mysql \
	down-k8s-local

# ---------------------------------------------------------------------------
# Aide 1 écran — groupée par parcours utilisateur
# ---------------------------------------------------------------------------
help:
	@printf '\n'
	@printf '================================================================================\n'
	@printf '  ai-guard — Prise en main 5 min  |  %s  |  ALLOW_ROOTFUL=%s\n' "$(HOST_LABEL)" "$(ALLOW_ROOTFUL)"
	@printf '================================================================================\n\n'
	@printf '1. DÉMARRAGE EXPRESS (5 MINUTES)\n'
	@printf '   make quickstart            Vérifie tout, lance la pile locale + smoke test + guide\n'
	@printf '   make up                    Pile recommandée Docker SQLite + Dashboard (http://127.0.0.1:%s)\n' "$(DASHBOARD_PORT)"
	@printf '   make up-native             Démarrage ultra-rapide sans conteneur (Rust natif + SQLite + UI)\n'
	@printf '   make up-sso                Pile avec SSO OIDC (détecte ovtp-ops sinon Keycloak DEMO local)\n'
	@printf '   make up-broker             Broker complet + workers confinés (network=none) + Egress P1/G05\n'
	@printf '   make up-guardport          Mode 3 GuardPort v1.1 mTLS (prêt pour Unleash, port %s)\n' "$(GUARDPORT_PORT)"
	@printf '   make up-aifm               Mode 2 AIFM-023 (/api/v1/installations/*) + Dashboard\n'
	@printf '   make up-mysql              MySQL 8.4 durci TLS (ou MYSQL_MODE=mtls, port %s)\n' "$(MYSQL_PORT)"
	@printf '   make up-k8s                Recette Kubernetes locale (%s) + doctor --check-permissions\n\n' "$(K8S_CONTEXT)"
	@printf '2. TESTER & DÉCOUVRIR EN 1 COMMANDE\n'
	@printf '   make demo                  Parcours guidé : santé -> action autorisée -> SSRF bloqué -> verify-audit\n'
	@printf '   make test-quick            Vérif rapide (< 30s) : santé, auth, RBAC, politique & audit\n'
	@printf '   make examples              Lister les 7 scénarios exécutables (examples/scenarios/)\n'
	@printf '   make example-<nom>         Lancer un scénario : quickstart | egress | broker-export |\n'
	@printf '                              persistent-session | sso | guardport-unleash | k8s-aifm\n\n'
	@printf '3. EXPLOITER & DÉBOGUER\n'
	@printf '   make doctor                Diagnostiquer Rust, Node, Docker/Podman, OpenSSL 3, ports & droits\n'
	@printf '   make status                Tableau des piles actives, ports, URLs et santé\n'
	@printf '   make logs [SERVICE=...]    Logs lisibles (ex. make logs SERVICE=gateway)\n'
	@printf '   make verify-audit          Vérifier cryptographiquement la chaîne d’audit SQLite\n'
	@printf '   make down / make down-all  Arrêt propre sans perte de données (ne touche jamais ovtp-ops)\n'
	@printf '   make reset CONFIRM=1       Réinitialisation complète de %s (exige CONFIRM=1)\n\n' "$(AIGUARD_CONFIG)"
	@printf 'Aide avancée (54 cibles historiques Docker/Podman/Qwen/Jev/K8s) : make help-advanced\n'
	@printf 'Guide pas-à-pas : docs/quickstart.md  |  Ports : GATEWAY_PORT=%s DASHBOARD_PORT=%s\n\n' "$(GATEWAY_PORT)" "$(DASHBOARD_PORT)"

help-advanced:
	@printf '\n=== Cibles avancées & rétrocompatibles (mk/stacks.mk) ===\n'
	@printf '  Hôte natif : native-local-sqlite | native-local-guardport | native-local-aifm\n'
	@printf '  Broker     : broker-docker-local | broker-podman-local | broker-allow-session-egress\n'
	@printf '  Docker     : docker-local-sqlite[-rules|-jev] | docker-local-qwen | docker-local-sso | docker-local-mysql-{tls,mtls}\n'
	@printf '  Podman     : podman-local-sqlite[-rules|-jev] | podman-local-qwen | podman-local-sso | podman-local-mysql-{tls,mtls}\n'
	@printf '  Kubernetes : k8s-preflight | k8s-local-inspect | k8s-local-up | k8s-local-doctor | k8s-local-test-netpol\n'
	@printf '  Build/Diag : check-prereqs | check-docker | check-podman | check-k8s | build-cli | build-front | diagnose | test-quick-ci\n'
	@printf '  Arrêts     : down-native-local-* | down-broker-* | down-docker-local-* | down-podman-local-* | down-k8s-local | down-all\n'
	@printf '  Variables  : PROFILE=%s QUICKSTART_MODE=%s ALLOW_ROOTFUL=%s AIGUARD_CONFIG=%s CARGO_TARGET_DIR=%s\n\n' \
	  "$(PROFILE)" "$(QUICKSTART_MODE)" "$(ALLOW_ROOTFUL)" "$(AIGUARD_CONFIG)" "$(CARGO_TARGET_DIR)"

# ---------------------------------------------------------------------------
# Prévols intelligents : doctor & contrôle ports
# ---------------------------------------------------------------------------
doctor:
	@set -eu; \
	issues=0; \
	printf '\n=== ai-guard doctor — Diagnostic de votre poste (%s) ===\n' "$(HOST_LABEL)"; \
	if [ "$(IS_SMB_CHECKOUT)" = "1" ]; then \
	  printf '  [INFO] Volume réseau/SMB détecté -> CARGO_TARGET_DIR=%s (évite os error 45)\n' "$(CARGO_TARGET_DIR)"; \
	fi; \
	if command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then \
	  expected_rust=$$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml | head -n 1); \
	  printf '  [OK]   Rust      : %s (attendu : %s)\n' "$$(rustc --version)" "$$expected_rust"; \
	else \
	  printf '  [KO]   Rust      : absent -> installez rustup : https://rustup.rs\n'; issues=$$((issues + 1)); \
	fi; \
	if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then \
	  printf '  [OK]   Node/npm  : %s / npm %s\n' "$$(node --version)" "$$(npm --version)"; \
	else \
	  printf '  [WARN] Node/npm  : absent (requis pour `make up-native` / `front/`; installez Node 20+)\n'; \
	fi; \
	if [ -n "$(OPENSSL_BIN)" ] && [ -x "$(OPENSSL_BIN)" ]; then \
	  ov=$$("$(OPENSSL_BIN)" version 2>/dev/null || true); \
	  case "$$ov" in \
	    OpenSSL\ 3.*) printf '  [OK]   OpenSSL 3 : %s (%s)\n' "$$ov" "$(OPENSSL_BIN)";; \
	    *) printf '  [WARN] OpenSSL   : %s (OpenSSL 3 requis pour MySQL/mTLS -> `brew install openssl@3` sur macOS)\n' "$$ov";; \
	  esac; \
	else \
	  printf '  [WARN] OpenSSL 3 : absent -> `brew install openssl@3` (macOS) ou `apt install openssl` (Linux)\n'; \
	fi; \
	if command -v docker >/dev/null 2>&1; then \
	  if python3 -c 'import subprocess,sys; subprocess.run(["docker","info"],timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)' 2>/dev/null; then \
	    printf '  [OK]   Docker    : %s (daemon actif, ALLOW_ROOTFUL=%s)\n' "$$(docker --version)" "$(ALLOW_ROOTFUL)"; \
	  else \
	    printf '  [WARN] Docker    : installé mais daemon ARRÊTÉ ou saturé -> ouvrez Docker Desktop (ou utilisez `make up-native`)\n'; \
	  fi; \
	else \
	  printf '  [WARN] Docker    : absent (utilisez `make up-native` sans conteneur ou installez Docker/Podman)\n'; \
	fi; \
	if [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then \
	  printf '  [OK]   Podman    : %s (%s)\n' "$$("$(PODMAN_BIN)" --version)" "$(PODMAN_BIN)"; \
	else \
	  printf '  [INFO] Podman    : non détecté (optionnel)\n'; \
	fi; \
	if command -v kubectl >/dev/null 2>&1; then \
	  kctx=$$(kubectl config current-context 2>/dev/null || echo 'aucun'); \
	  printf '  [OK]   kubectl   : présent (contexte courant : %s)\n' "$$kctx"; \
	else \
	  printf '  [INFO] kubectl   : absent (optionnel, requis uniquement pour `make up-k8s`)\n'; \
	fi; \
	for port_pair in "Dashboard:$(DASHBOARD_PORT)" "Gateway:$(GATEWAY_PORT)"; do \
	  label=$${port_pair%%:*}; port=$${port_pair##*:}; \
	  busy=0; \
	  if command -v lsof >/dev/null 2>&1; then \
	    lsof -nP -iTCP:"$$port" -sTCP:LISTEN >/dev/null 2>&1 && busy=1 || true; \
	  elif command -v ss >/dev/null 2>&1; then \
	    ss -ltn 2>/dev/null | grep -q ":$$port " && busy=1 || true; \
	  fi; \
	  if [ "$$busy" -eq 1 ]; then \
	    if curl -sf --max-time 1 "http://127.0.0.1:$$port/healthz" >/dev/null 2>&1; then \
	      printf '  [INFO] Port %-9s %s : occupé par une pile ai-guard active (ok pour `make demo` / `make down`)\n' "$$label" "$$port"; \
	    else \
	      printf '  [WARN] Port %-9s %s : occupé par un autre processus -> utilisez GATEWAY_PORT=... DASHBOARD_PORT=...\n' "$$label" "$$port"; \
	    fi; \
	  else \
	    printf '  [OK]   Port %-9s %s : libre\n' "$$label" "$$port"; \
	  fi; \
	done; \
	if [ -d "$(AIGUARD_CONFIG)" ]; then \
	  mode=$$(stat -f '%Lp' "$(AIGUARD_CONFIG)" 2>/dev/null || stat -c '%a' "$(AIGUARD_CONFIG)" 2>/dev/null || echo '???'); \
	  if [ "$$mode" = "700" ]; then \
	    printf '  [OK]   Config    : %s (mode 0700)\n' "$(AIGUARD_CONFIG)"; \
	  else \
	    printf '  [WARN] Config    : %s (mode %s -> recommandé : chmod 0700 %s)\n' "$(AIGUARD_CONFIG)" "$$mode" "$(AIGUARD_CONFIG)"; \
	  fi; \
	else \
	  printf '  [OK]   Config    : %s (sera créé en mode 0700 au premier démarrage)\n' "$(AIGUARD_CONFIG)"; \
	fi; \
	if python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",18440),1.0); s.close()' 2>/dev/null; then \
	  printf '  [OK]   SSO mutualisé : Keycloak ovtp-ops détecté sur https://sso.ovpt.test:18440\n'; \
	else \
	  printf '  [INFO] SSO mutualisé : ovtp-ops inactif (`make up-sso` démarrera Keycloak DEMO local)\n'; \
	fi; \
	if [ "$$issues" -gt 0 ]; then \
	  printf '\n[ERREUR] %s prérequis bloquant(s) détecté(s). Corrigez les lignes [KO] ci-dessus.\n\n' "$$issues" >&2; exit 1; \
	fi; \
	printf '\n[OK] Poste prêt. Prochaine commande recommandée : make quickstart\n\n'

check-ports:
	@set -eu; \
	for port_pair in "Gateway:$(GATEWAY_PORT)" "Dashboard:$(DASHBOARD_PORT)"; do \
	  label=$${port_pair%%:*}; port=$${port_pair##*:}; \
	  busy=0; \
	  if command -v lsof >/dev/null 2>&1; then \
	    lsof -nP -iTCP:"$$port" -sTCP:LISTEN >/dev/null 2>&1 && busy=1 || true; \
	  elif command -v ss >/dev/null 2>&1; then \
	    ss -ltn 2>/dev/null | grep -q ":$$port " && busy=1 || true; \
	  fi; \
	  if [ "$$busy" -eq 1 ]; then \
	    if curl -sf --max-time 1 "http://127.0.0.1:$$port/healthz" >/dev/null 2>&1; then \
	      printf '[info] Port %s (%s) déjà servi par ai-guard — réutilisation/réouverture sûre.\n' "$$port" "$$label"; \
	    else \
	      printf '[ERREUR] Le port %s (%s) est déjà occupé par un autre processus.\n' "$$port" "$$label" >&2; \
	      printf '[AIDE]   Arrêtez le processus occupant ce port ou relancez avec :\n' >&2; \
	      printf '         make quickstart GATEWAY_PORT=18789 DASHBOARD_PORT=14009\n' >&2; \
	      exit 1; \
	    fi; \
	  fi; \
	done

# ---------------------------------------------------------------------------
# Bloc 1 — Démarrage express (5 minutes) & façades `make up-*`
# ---------------------------------------------------------------------------
quickstart: doctor check-ports
	@set -eu; \
	mkdir -p "$(AIGUARD_CONFIG)" && chmod 700 "$(AIGUARD_CONFIG)"; \
	printf 'owner=ai-guard-make-dev\nstack=%s\n' "$(STACK_DOCKER_SQLITE)" > "$(AIGUARD_CONFIG)/.ai-guard-dev-disposable" && chmod 600 "$(AIGUARD_CONFIG)/.ai-guard-dev-disposable"; \
	mode="$(QUICKSTART_MODE)"; \
	if [ "$$mode" = "auto" ]; then \
	  if command -v docker >/dev/null 2>&1 \
	     && python3 -c 'import subprocess; subprocess.run(["docker","info"],timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True); subprocess.run(["docker","image","inspect","$(CONTROL_IMAGE)"],timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True); subprocess.run(["docker","image","inspect","agentsandbox-worker:local"],timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)' 2>/dev/null; then \
	    mode="docker-cached"; \
	  else \
	    mode="native"; \
	  fi; \
	fi; \
	printf '[quickstart] Mode retenu : %s (surchargeable via QUICKSTART_MODE=native|docker)\n' "$$mode"; \
	if [ "$$mode" = "docker-cached" ]; then \
	  $(MAKE) --no-print-directory docker-local-sqlite PROFILE="$(QUICKSTART_PROFILE)" SKIP_IMAGE_BUILD=1 ALLOW_ROOTFUL="$(ALLOW_ROOTFUL)" GATEWAY_PORT="$(GATEWAY_PORT)" DASHBOARD_PORT="$(DASHBOARD_PORT)"; \
	  cred="$(CFG_DOCKER_SQLITE)/native-local/credential"; \
	elif [ "$$mode" = "docker" ]; then \
	  $(MAKE) --no-print-directory docker-local-sqlite PROFILE="$(QUICKSTART_PROFILE)" ALLOW_ROOTFUL="$(ALLOW_ROOTFUL)" GATEWAY_PORT="$(GATEWAY_PORT)" DASHBOARD_PORT="$(DASHBOARD_PORT)"; \
	  cred="$(CFG_DOCKER_SQLITE)/native-local/credential"; \
	else \
	  $(MAKE) --no-print-directory native-local-sqlite PROFILE="$(QUICKSTART_PROFILE)" GATEWAY_PORT="$(GATEWAY_PORT)" DASHBOARD_PORT="$(DASHBOARD_PORT)"; \
	  cred="$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential"; \
	fi; \
	printf '[quickstart] Attente /healthz sur Gateway (:%s) et Dashboard (:%s)...\n' "$(GATEWAY_PORT)" "$(DASHBOARD_PORT)"; \
	ok=0; \
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do \
	  if curl -sf --max-time 2 "http://127.0.0.1:$(GATEWAY_PORT)/healthz" >/dev/null 2>&1 \
	     && curl -sf --max-time 2 "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" >/dev/null 2>&1; then \
	    ok=1; break; \
	  fi; \
	  sleep 1; \
	done; \
	if [ "$$ok" -ne 1 ]; then \
	  printf '[ERREUR] /healthz indisponible après 15s. Consultez `make logs`.\n' >&2; exit 1; \
	fi; \
	printf '[quickstart] Smoke test cryptographique (verify-audit)...\n'; \
	"$(CARGO_TARGET_DIR)/$(QUICKSTART_PROFILE)/agentsandbox" verify-audit \
	  --gateway "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --credential-file "$$cred"; \
	printf '\n╔══════════════════════════════════════════════════════════════════════════════╗\n'; \
	printf '║  ai-guard est PRÊT (smoke test & chaîne d’audit vérifiés)                   ║\n'; \
	printf '╠══════════════════════════════════════════════════════════════════════════════╣\n'; \
	printf '║  Dashboard Web : http://127.0.0.1:%-42s ║\n' "$(DASHBOARD_PORT)"; \
	printf '║  Gateway API   : http://127.0.0.1:%-42s ║\n' "$(GATEWAY_PORT)"; \
	printf '║  Connexion     : jeton 0600 (jamais imprimé en clair) :                     ║\n'; \
	printf '║    %-72s ║\n' "$$cred"; \
	printf '║    Commande locale : cat "%s"\n' "$$cred"; \
	printf '╠══════════════════════════════════════════════════════════════════════════════╣\n'; \
	printf '║  3 prochaines commandes à essayer :                                         ║\n'; \
	printf '║    1. make demo          (action autorisée + SSRF bloqué + verify-audit)    ║\n'; \
	printf '║    2. make test-quick    (santé + auth + RBAC + politique + audit < 30s)    ║\n'; \
	printf '║    3. make down          (arrêt propre, données & audit conservés)          ║\n'; \
	printf '╚══════════════════════════════════════════════════════════════════════════════╝\n\n'

up: check-ports
	@set -eu; \
	mkdir -p "$(AIGUARD_CONFIG)" && chmod 700 "$(AIGUARD_CONFIG)"; \
	printf 'owner=ai-guard-make-dev\nstack=%s\n' "$(STACK_DOCKER_SQLITE)" > "$(AIGUARD_CONFIG)/.ai-guard-dev-disposable" && chmod 600 "$(AIGUARD_CONFIG)/.ai-guard-dev-disposable"; \
	$(MAKE) --no-print-directory docker-local-sqlite

up-native: check-ports
	@set -eu; \
	mkdir -p "$(AIGUARD_CONFIG)" && chmod 700 "$(AIGUARD_CONFIG)"; \
	printf 'owner=ai-guard-make-dev\nstack=%s\n' "$(STACK_DOCKER_SQLITE)" > "$(AIGUARD_CONFIG)/.ai-guard-dev-disposable" && chmod 600 "$(AIGUARD_CONFIG)/.ai-guard-dev-disposable"; \
	$(MAKE) --no-print-directory native-local-sqlite

up-sso:
	@set -eu; \
	if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^ovtp-ops-sso-proxy-1$$'; then \
	  printf '\n[sso] Keycloak mutualisé ovtp-ops détecté (https://sso.ovpt.test:18440/realms/ai-guard).\n'; \
	  if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^ai-guard-live-gateway-1$$'; then \
	    printf '[OK]  Pile ai-guard-live déjà raccordée au Keycloak mutualisé :\n'; \
	    printf '      - Dashboard HTTPS : https://localhost:18444\n'; \
	    printf '      - Dashboard HTTP  : http://127.0.0.1:14000\n'; \
	    printf '      - Gateway API     : http://127.0.0.1:18787\n'; \
	    printf '      - IdP OIDC        : https://sso.ovpt.test:18440/realms/ai-guard\n'; \
	    printf '      Pour forcer le Keycloak DEMO isolé : make docker-local-sso\n\n'; \
	  else \
	    printf '[info] Utilisez `deploy/docker/compose.ovtp-sso-tls-jev.yaml` (voir docs/quickstart.md)\n'; \
	    printf '       ou lancez le Keycloak DEMO isolé via : make docker-local-sso\n\n'; \
	  fi; \
	else \
	  printf '[sso] Keycloak mutualisé ovtp-ops absent -> démarrage du Keycloak DEMO local (loopback)...\n'; \
	  $(MAKE) --no-print-directory docker-local-sso; \
	fi

up-broker: check-ports broker-docker-local

up-guardport: native-local-guardport

up-aifm: check-ports native-local-aifm

up-mysql:
	@set -eu; \
	case "$(MYSQL_MODE)" in \
	  mtls) $(MAKE) --no-print-directory docker-local-mysql-mtls ;; \
	  tls)  $(MAKE) --no-print-directory docker-local-mysql-tls ;; \
	  *)    printf '[ERREUR] MYSQL_MODE="%s" invalide (attendu : tls ou mtls).\n' "$(MYSQL_MODE)" >&2; exit 1 ;; \
	esac

up-k8s: k8s-local-up k8s-local-doctor

# ---------------------------------------------------------------------------
# Bloc 2 — Tester & Découvrir en 1 commande (`demo`, `test-quick`, `example-*`)
# ---------------------------------------------------------------------------
demo:
	@set -eu; \
	bash examples/scenarios/01-quickstart-first-run/run.sh \
	  --gateway-port "$(GATEWAY_PORT)" \
	  --dashboard-port "$(DASHBOARD_PORT)" \
	  --config-root "$(AIGUARD_CONFIG)" \
	  --target-dir "$(CARGO_TARGET_DIR)"

test-quick:
	@set -eu; \
	printf '\n=== ai-guard test-quick (< 30s) ===\n'; \
	if curl -sf --max-time 2 "http://127.0.0.1:$(GATEWAY_PORT)/healthz" >/dev/null 2>&1; then \
	  printf '[1/5] Santé Gateway (:%s) + Dashboard (:%s)...\n' "$(GATEWAY_PORT)" "$(DASHBOARD_PORT)"; \
	  curl -sf --max-time 2 "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" >/dev/null && printf '      -> /healthz Gateway + Dashboard : OK\n'; \
	  printf '[2/5] Garde fail-closed sans jeton...\n'; \
	  code_noauth=$$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$(GATEWAY_PORT)/api/v1/human/identity"); \
	  [ "$$code_noauth" = "401" ] || { printf '      [KO] Route protégée sans jeton a répondu HTTP %s (attendu 401)\n' "$$code_noauth" >&2; exit 1; }; \
	  printf '      -> HTTP 401 OK\n'; \
	  cred=""; \
	  for c in "$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential" \
	           "$(CFG_DOCKER_SQLITE)/native-local/credential" \
	           "$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential" \
	           "$(CFG_NATIVE_AIFM)/native/closure/initial-operator/credential"; do \
	    [ -f "$$c" ] && cred="$$c" && break; \
	  done; \
	  if [ -n "$$cred" ]; then \
	    printf '[3/5] Auth nominative + RBAC...\n'; \
	    id_json=$$(printf 'header = "Authorization: Bearer %s"\n' "$$(cat "$$cred")" | curl -sf --max-time 3 -K - "http://127.0.0.1:$(GATEWAY_PORT)/api/v1/human/identity"); \
	    ctx=$$(python3 -c 'import json,sys; ctxs=json.loads(sys.argv[1]).get("contexts") or []; c=next((x for x in ctxs if x.get("mode")=="administration"), ctxs[0] if ctxs else {}); print(c.get("id",""))' "$$id_json"); \
	    [ -n "$$ctx" ] || { printf '      [KO] Contexte RBAC absent\n' >&2; exit 1; }; \
	    printf '      -> Identité + contexte RBAC : HTTP 200 OK\n'; \
	    printf '[4/5] Politique (allow /workspace + deny /etc/shadow + SSRF 169.254.169.254)...\n'; \
	    sim_ok=$$(printf 'header = "Authorization: Bearer %s"\n' "$$(cat "$$cred")" | curl -sf --max-time 3 -K - -H "X-AiGuard-Context: $$ctx" -H "Content-Type: application/json" -d '{"version":1,"kind":"action","action_kind":"file_read","target":"/workspace/README.md"}' "http://127.0.0.1:$(GATEWAY_PORT)/api/v1/human/policy/simulate"); \
	    sim_ko=$$(printf 'header = "Authorization: Bearer %s"\n' "$$(cat "$$cred")" | curl -sf --max-time 3 -K - -H "X-AiGuard-Context: $$ctx" -H "Content-Type: application/json" -d '{"version":1,"kind":"action","action_kind":"file_read","target":"/etc/shadow"}' "http://127.0.0.1:$(GATEWAY_PORT)/api/v1/human/policy/simulate"); \
	    python3 -c 'import json,sys; a=json.loads(sys.argv[1]); b=json.loads(sys.argv[2]); assert a["verdict"]=="allow", a; assert b["verdict"] in ("deny","review","require_approval"), b; print("      -> allow=" + a["verdict"] + ", deny=" + b["verdict"] + " OK")' "$$sim_ok" "$$sim_ko"; \
	    printf '[5/5] Intégrité cryptographique de la chaîne d’audit...\n'; \
	    bin=""; \
	    for b in "$(CARGO_TARGET_DIR)/debug/agentsandbox" "$(CARGO_TARGET_DIR)/release/agentsandbox" "$(AIGUARD_BIN)"; do \
	      [ -x "$$b" ] && bin="$$b" && break; \
	    done; \
	    if [ -n "$$bin" ]; then \
	      "$$bin" verify-audit --gateway "http://127.0.0.1:$(GATEWAY_PORT)" --credential-file "$$cred" >/dev/null; \
	      printf '      -> agentsandbox verify-audit : valid=true OK\n'; \
	    else \
	      printf '      [KO] Binaire agentsandbox introuvable pour verify-audit (lancez `make build` ou `make quickstart`)\n' >&2; exit 1; \
	    fi; \
	  else \
	    printf '      [KO] Gateway actif mais aucun fichier credential 0600 trouvé sous %s\n' "$(AIGUARD_CONFIG)" >&2; exit 1; \
	  fi; \
	else \
	  printf '[info] Aucune pile active sur :%s -> exécution des contrôles statiques rapides (lancez `make quickstart` pour les sondes live).\n' "$(GATEWAY_PORT)"; \
	  cargo fmt --all -- --check; \
	fi; \
	printf '[OK] test-quick PASS.\n\n'

test-quick-ci: check-prereqs
	@set -eu; \
	printf '[test-ci] 1/3 cargo fmt --check...\n'; \
	cargo fmt --all -- --check; \
	printf '[test-ci] 2/3 Frontend tsc + suite tests...\n'; \
	if [ ! -d front/node_modules ]; then (cd front && npm ci); fi; \
	(cd front && ./node_modules/.bin/tsc --noEmit && npm test); \
	printf '[test-ci] 3/3 release_workflow_guard...\n'; \
	CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)" cargo test --locked --offline --test release_workflow_guard

examples:
	@printf '\n=== Scénarios exécutables ai-guard (examples/scenarios/) ===\n'
	@printf '  1. make example-quickstart          Premier démarrage, action autorisée/refusée & verify-audit\n'
	@printf '  2. make example-egress              Politique Egress P1/G05, simulation & blocage SSRF 169.254.169.254\n'
	@printf '  3. make example-broker-export       Worker confiné (network=none), diff & export vers destination neuve\n'
	@printf '  4. make example-persistent-session  Session longue persistante, checkpoint SHA-256 & kill-switch\n'
	@printf '  5. make example-sso                 SSO OIDC multi-tenants (Admin vs User, Entreprise A vs B)\n'
	@printf '  6. make example-guardport-unleash   GuardPort v1.1 mTLS + HMAC RFC 8785 JCS + approval_v1 + révocation\n'
	@printf '  7. make example-k8s-aifm            Kubernetes local + doctor --check-permissions + Mode 2 AIFM\n'
	@printf '\nCatalogue complet : examples/README.fr.md (FR) | examples/README.md (EN)\n\n'

example-quickstart:
	@bash examples/scenarios/01-quickstart-first-run/run.sh --gateway-port "$(GATEWAY_PORT)" --dashboard-port "$(DASHBOARD_PORT)" --config-root "$(AIGUARD_CONFIG)" --target-dir "$(CARGO_TARGET_DIR)"

example-egress:
	@bash examples/scenarios/02-egress-policy-and-ssrf/run.sh --gateway-port "$(GATEWAY_PORT)" --config-root "$(AIGUARD_CONFIG)" --target-dir "$(CARGO_TARGET_DIR)"

example-broker-export:
	@bash examples/scenarios/03-broker-confined-worker-and-export/run.sh --target-dir "$(CARGO_TARGET_DIR)"

example-persistent-session:
	@bash examples/scenarios/04-persistent-session-and-killswitch/run.sh --target-dir "$(CARGO_TARGET_DIR)"

example-sso:
	@bash examples/scenarios/05-sso-oidc-multi-tenant/run.sh

example-guardport-unleash:
	@bash examples/scenarios/06-unleash-guardport-mtls/run.sh --target-dir "$(CARGO_TARGET_DIR)"

example-k8s-aifm:
	@bash examples/scenarios/07-kubernetes-local-and-aifm/run.sh --k8s-context "$(K8S_CONTEXT)" --target-dir "$(CARGO_TARGET_DIR)"

# ---------------------------------------------------------------------------
# Bloc 3 — Exploiter & Déboguer (`status`, `logs`, `verify-audit`, `down`, `reset`)
# ---------------------------------------------------------------------------
status:
	@set -eu; \
	printf '\n=== État des environnements ai-guard (%s) ===\n' "$(HOST_LABEL)"; \
	printf '  %-16s %-10s %-28s %s\n' "PILE" "ÉTAT" "URL / PORT" "DÉTAIL"; \
	printf '  %-16s %-10s %-28s %s\n' "----------------" "----------" "----------------------------" "------------------------------"; \
	gw_h=$$(curl -sf --max-time 1 "http://127.0.0.1:$(GATEWAY_PORT)/healthz" >/dev/null 2>&1 && echo "ACTIF" || echo "arrêté"); \
	db_h=$$(curl -sf --max-time 1 "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" >/dev/null 2>&1 && echo "ACTIF" || echo "arrêté"); \
	printf '  %-16s %-10s %-28s %s\n' "Gateway défaut" "$$gw_h" "http://127.0.0.1:$(GATEWAY_PORT)" "/healthz"; \
	printf '  %-16s %-10s %-28s %s\n' "Dashboard défaut" "$$db_h" "http://127.0.0.1:$(DASHBOARD_PORT)" "/healthz"; \
	for pair in "native:$(CFG_NATIVE_SQLITE)" "guardport:$(CFG_NATIVE_GUARDPORT)" "aifm:$(CFG_NATIVE_AIFM)" "broker-docker:$(CFG_BROKER_DOCKER)" "broker-podman:$(CFG_BROKER_PODMAN)"; do \
	  label=$${pair%%:*}; dir=$${pair##*:}; \
	  for svc in gateway dashboard broker; do \
	    pidf="$$dir/run/$$svc.pid"; \
	    if [ -f "$$pidf" ] && kill -0 "$$(cat "$$pidf")" 2>/dev/null; then \
	      printf '  %-16s %-10s %-28s PID %s\n' "$$label/$$svc" "ACTIF" "$$dir" "$$(cat "$$pidf")"; \
	    fi; \
	  done; \
	done; \
	if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then \
	  printf '\n--- Conteneurs Docker (ai-guard & SSO) ---\n'; \
	  docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' | grep -E 'NAMES|agentsandbox|ai-guard|ovtp-ops|mysql' || echo '  (aucun conteneur actif)'; \
	fi; \
	if [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then \
	  pout=$$("$(PODMAN_BIN)" ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null || true); \
	  if [ -n "$$pout" ]; then printf '\n--- Conteneurs Podman ---\n%s\n' "$$pout"; fi; \
	fi; \
	if command -v kubectl >/dev/null 2>&1 && [ "$$(kubectl config current-context 2>/dev/null || true)" = "$(K8S_CONTEXT)" ]; then \
	  printf '\n--- Namespaces Kubernetes ai-guard (%s) ---\n' "$(K8S_CONTEXT)"; \
	  kubectl --context "$(K8S_CONTEXT)" get namespaces -o custom-columns='NAME:.metadata.name,STATUS:.status.phase' 2>/dev/null | grep -E 'NAME|^ai-guard' || echo '  (aucun namespace ai-guard actif)'; \
	fi; \
	printf '\n'

logs:
	@set -eu; \
	found=0; \
	for dir in "$(CFG_NATIVE_SQLITE)" "$(CFG_NATIVE_GUARDPORT)" "$(CFG_NATIVE_AIFM)" "$(CFG_BROKER_DOCKER)" "$(CFG_BROKER_PODMAN)"; do \
	  if [ -d "$$dir/run" ]; then \
	    for svc in gateway dashboard broker; do \
	      if [ -n "$(SERVICE)" ] && [ "$(SERVICE)" != "$$svc" ]; then continue; fi; \
	      lf="$$dir/run/$$svc.log"; \
	      if [ -f "$$lf" ]; then \
	        printf '=== %s (40 dernières lignes) ===\n' "$$lf"; \
	        tail -n 40 "$$lf"; \
	        found=1; \
	      fi; \
	    done; \
	  fi; \
	done; \
	if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then \
	  if docker compose -p "$(STACK_DOCKER_SQLITE)" -f deploy/docker/compose.yaml ps -q 2>/dev/null | grep -q .; then \
	    printf '=== Logs Docker Compose (%s) ===\n' "$(STACK_DOCKER_SQLITE)"; \
	    docker compose -p "$(STACK_DOCKER_SQLITE)" -f deploy/docker/compose.yaml logs --tail 40 $(SERVICE); \
	    found=1; \
	  fi; \
	fi; \
	if [ "$$found" -eq 0 ]; then \
	  printf '[logs] Aucun log actif trouvé. Lancez d’abord `make quickstart` ou `make up`.\n'; \
	fi

verify-audit:
	@set -eu; \
	bin=""; \
	for b in "$(CARGO_TARGET_DIR)/debug/agentsandbox" "$(CARGO_TARGET_DIR)/release/agentsandbox" "$(AIGUARD_BIN)"; do \
	  [ -x "$$b" ] && bin="$$b" && break; \
	done; \
	if [ -z "$$bin" ]; then \
	  $(MAKE) --no-print-directory build-cli; \
	  bin="$(AIGUARD_BIN)"; \
	fi; \
	cred=""; \
	if [ -f "$(CFG_BROKER_DOCKER)/run/gateway.pid" ] && kill -0 "$$(cat "$(CFG_BROKER_DOCKER)/run/gateway.pid")" 2>/dev/null && [ -f "$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_BROKER_PODMAN)/run/gateway.pid" ] && kill -0 "$$(cat "$(CFG_BROKER_PODMAN)/run/gateway.pid")" 2>/dev/null && [ -f "$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_NATIVE_SQLITE)/run/gateway.pid" ] && kill -0 "$$(cat "$(CFG_NATIVE_SQLITE)/run/gateway.pid")" 2>/dev/null && [ -f "$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_NATIVE_AIFM)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_NATIVE_AIFM)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_DOCKER_SQLITE)/native-local/credential" ]; then \
	  cred="$(CFG_DOCKER_SQLITE)/native-local/credential"; \
	elif [ -f "$(CFG_PODMAN_SQLITE)/native-local/credential" ]; then \
	  cred="$(CFG_PODMAN_SQLITE)/native-local/credential"; \
	fi; \
	if [ -z "$$cred" ]; then \
	  printf '[ERREUR] Aucun credential opérateur trouvé sous %s — lancez d’abord `make quickstart`.\n' "$(AIGUARD_CONFIG)" >&2; \
	  exit 1; \
	fi; \
	printf '[audit] Vérification cryptographique de la chaîne d’audit via http://127.0.0.1:%s...\n' "$(GATEWAY_PORT)"; \
	"$$bin" verify-audit --gateway "http://127.0.0.1:$(GATEWAY_PORT)" --credential-file "$$cred"

down: down-native-local-sqlite
	@set -eu; \
	if [ -d "$(CFG_DOCKER_SQLITE)" ] && command -v docker >/dev/null 2>&1 \
	   && python3 -c 'import subprocess; subprocess.run(["docker","info"],timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)' 2>/dev/null; then \
	  $(MAKE) --no-print-directory down-docker-local-sqlite; \
	fi; \
	printf '[down] Pile par défaut arrêtée proprement (données, volumes & ovtp-ops préservés).\n'

reset:
	@set -eu; \
	if [ "$(CONFIRM)" != "1" ]; then \
	  printf '[SÉCURITÉ] `make reset` supprime uniquement l’état de développement dans %s\n' "$(AIGUARD_CONFIG)" >&2; \
	  printf '           et les volumes Compose locaux du projet `%s`.\n' "$(STACK_DOCKER_SQLITE)" >&2; \
	  printf '           (Ne touche JAMAIS à ovtp_ops_pg_data, ovtp-ops ni aux autres produits.)\n' >&2; \
	  printf '           Relancez avec : make reset CONFIRM=1\n' >&2; \
	  exit 1; \
	fi; \
	case "$(AIGUARD_CONFIG)" in \
	  ""|"/"|"$(HOME)"|*ovtp-ops*|*ovtp_ops*) \
	    printf '[ERREUR] AIGUARD_CONFIG="%s" refusé par garde-fou anti-destruction.\n' "$(AIGUARD_CONFIG)" >&2; exit 1;; \
	esac; \
	if [ -L "$(AIGUARD_CONFIG)" ]; then \
	  printf '[ERREUR] AIGUARD_CONFIG="%s" est un lien symbolique — refus fail-closed.\n' "$(AIGUARD_CONFIG)" >&2; exit 1; \
	fi; \
	if [ -e "$(AIGUARD_CONFIG)" ]; then \
	  marker="$(AIGUARD_CONFIG)/.ai-guard-dev-disposable"; \
	  if [ ! -f "$$marker" ] || [ -L "$$marker" ] || ! grep -qx 'owner=ai-guard-make-dev' "$$marker"; then \
	    printf '[ERREUR] %s ne porte pas le marqueur de développement jetable (.ai-guard-dev-disposable) — refus fail-closed pour préserver les données existantes.\n' "$(AIGUARD_CONFIG)" >&2; \
	    exit 1; \
	  fi; \
	fi; \
	$(MAKE) --no-print-directory down-all; \
	if [ -d "$(CFG_DOCKER_SQLITE)" ]; then \
	  if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then \
	    printf '[ERREUR] Une pile Docker (%s) existe dans %s mais le démon Docker est indisponible — arrêt fail-closed avant toute suppression.\n' "$(STACK_DOCKER_SQLITE)" "$(CFG_DOCKER_SQLITE)" >&2; \
	    exit 1; \
	  fi; \
	  docker compose -p "$(STACK_DOCKER_SQLITE)" -f deploy/docker/compose.yaml down -v; \
	fi; \
	rm -rf "$(AIGUARD_CONFIG)"; \
	printf '[reset] État local %s et volumes dev `%s` réinitialisés proprement (ovtp_ops_pg_data intact).\n' "$(AIGUARD_CONFIG)" "$(STACK_DOCKER_SQLITE)"

# ---------------------------------------------------------------------------
# Inclusion des 54 cibles avancées & rétrocompatibles
# ---------------------------------------------------------------------------
include mk/stacks.mk
