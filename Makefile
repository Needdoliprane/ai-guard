# ai-guard — Makefile de démarrage rapide, prérequis, build et environnements de test
# Compatible macOS (Apple Silicon / Intel) et Linux (x86_64 / ARM64)
#
# Usage rapide après `git pull` :
#   make help                           # Afficher toutes les cibles, options et plateforme détectée
#   make native-local-sqlite            # Hôte natif SQLite (sans conteneur, le plus rapide)
#   make docker-local-sqlite            # Full local Docker + SQLite (ALLOW_ROOTFUL=1 sur Docker Desktop)
#   make podman-local-sqlite            # Full local Podman rootless + SQLite (auto-socket macOS / natif Linux)
#   make docker-local-sqlite-rules      # Docker + SQLite + juge déterministe rust-rules
#   make docker-local-sqlite-jev        # Docker + SQLite + Jev TypeSafe réel (JEV_KEY_FILE=...)
#   make docker-local-qwen              # IA locale conteneurisée Qwen2.5-0.5B (<= 1 Go RAM)
#   make docker-local-sso               # Découverte SSO OIDC Keycloak local (DEMO loopback)
#   make podman-local-sso               # Découverte SSO OIDC Keycloak local sous Podman
#   make docker-local-mysql-tls         # MySQL 8.4 Docker durci TLSv1.3 (mot de passe + REQUIRE SSL)
#   make docker-local-mysql-mtls        # MySQL 8.4 Docker durci mTLS X.509 (REQUIRE X509)
#   make k8s-preflight                  # Prévol Kubernetes lecture seule (K8S_CONTEXT=docker-desktop|kind-...|minikube)
#
# Invariant architecture : ce Makefile n'embarque aucune logique métier ; il délègue
# systématiquement aux binaires Rust (agentsandbox, ai-guard-diagnose) et aux piles Compose.

.DEFAULT_GOAL := help
SHELL := /bin/sh

# ---------------------------------------------------------------------------
# Détection OS / Architecture (macOS & Linux) et outils portables
# ---------------------------------------------------------------------------
HOST_OS                := $(shell uname -s)
HOST_ARCH              := $(shell uname -m)

ifeq ($(HOST_OS),Darwin)
  HOST_LABEL           := macOS ($(HOST_ARCH))
  DETECTED_CPUS        := $(shell sysctl -n hw.ncpu 2>/dev/null || echo 2)
  # macOS livre /usr/bin/openssl = LibreSSL 3.3 (incompatible -noenc). Préférer OpenSSL 3 Homebrew.
  OPENSSL_BIN          ?= $(shell for p in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl /opt/homebrew/bin/openssl /usr/local/bin/openssl; do [ -x "$$p" ] && echo "$$p" && break; done || command -v openssl || true)
  # Podman Desktop sur macOS installe souvent dans /opt/podman/bin/podman.
  PODMAN_BIN           ?= $(shell for p in /opt/podman/bin/podman /opt/homebrew/bin/podman /usr/local/bin/podman; do [ -x "$$p" ] && echo "$$p" && break; done || command -v podman 2>/dev/null || true)
  # Podman sur macOS passe par la VM Podman Machine (socket Unix explicite pour agentsandbox).
  # Vérifie que le socket retourné par `podman machine inspect` existe réellement (insensible à TMPDIR), sinon utilise le lien symbolique stable ~/.local/share/containers/podman/machine/podman.sock.
  PODMAN_ENDPOINT      ?= $(shell if [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then sock=$$("$(PODMAN_BIN)" machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}' 2>/dev/null | head -n 1); home_sock="$(HOME)/.local/share/containers/podman/machine/podman.sock"; if [ -n "$$sock" ] && [ -S "$$sock" ]; then printf 'unix://%s' "$$sock"; elif [ -S "$$home_sock" ]; then printf 'unix://%s' "$$home_sock"; elif [ -n "$$sock" ]; then printf 'unix://%s' "$$sock"; else printf 'unix://%s' "$$home_sock"; fi; fi)
  DOCKER_ROOTFUL_HINT  := Sur macOS (Docker Desktop est rootful), relancez avec : ALLOW_ROOTFUL=1
else ifeq ($(HOST_OS),Linux)
  HOST_LABEL           := Linux ($(HOST_ARCH))
  DETECTED_CPUS        := $(shell nproc 2>/dev/null || echo 2)
  OPENSSL_BIN          ?= $(shell command -v openssl 2>/dev/null || true)
  PODMAN_BIN           ?= $(shell command -v podman 2>/dev/null || true)
  # Sur Linux, Podman rootless utilise son socket utilisateur natif sans VM (surchargeable via PODMAN_ENDPOINT).
  PODMAN_ENDPOINT      ?=
  DOCKER_ROOTFUL_HINT  := Sur Linux, utilisez Docker rootless ou ajoutez ALLOW_ROOTFUL=1 pour un daemon rootful
else
  HOST_LABEL           := $(HOST_OS) ($(HOST_ARCH))
  DETECTED_CPUS        := 2
  OPENSSL_BIN          ?= $(shell command -v openssl 2>/dev/null || true)
  PODMAN_BIN           ?= $(shell command -v podman 2>/dev/null || true)
  PODMAN_ENDPOINT      ?=
  DOCKER_ROOTFUL_HINT  := Ajoutez ALLOW_ROOTFUL=1 si votre moteur de conteneurs n'est pas en mode rootless
endif

# Parallélisme borné pour les builds conteneurs (au plus 4 pour préserver la RAM des VMs locales)
BUILD_JOBS             ?= $(shell n=$(DETECTED_CPUS); if [ "$$n" -gt 4 ] 2>/dev/null; then echo 4; elif [ "$$n" -lt 1 ] 2>/dev/null; then echo 1; else echo "$$n"; fi)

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
# Paramètres surchargeables en ligne de commande (ex: make docker-local-sqlite ALLOW_ROOTFUL=1)
# ---------------------------------------------------------------------------
PROFILE                ?= release
CARGO_TARGET_DIR       ?= $(CURDIR)/target
BIN_DIR                := $(CARGO_TARGET_DIR)/$(PROFILE)
AIGUARD_BIN            := $(BIN_DIR)/agentsandbox
DIAGNOSE_BIN           := $(BIN_DIR)/ai-guard-diagnose

AIGUARD_CONFIG         ?= $(HOME)/.ai-guard-dev
TENANT_ID              ?= tenant-local
OPERATOR_NAME          ?= Local Admin
OPERATOR_ORG           ?= Local Org

GATEWAY_PORT           ?= 8787
DASHBOARD_PORT         ?= 4000
LOCAL_AI_PORT          ?= 18090
MYSQL_PORT             ?= 13306
SSO_IDP_HOST           ?= keycloak.ai-guard.test
SSO_IDP_PORT           ?= 18080
K8S_CONTEXT            ?= docker-desktop

# Mettre ALLOW_ROOTFUL=1 sur Docker Desktop (macOS) ou un daemon Docker rootful (Linux)
ALLOW_ROOTFUL          ?= 0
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

# Noms de projets Compose isolés (aucune collision entre piles ni avec une prod)
STACK_DOCKER_SQLITE    ?= agentsandbox
STACK_PODMAN_SQLITE    ?= agentsandbox-podman
STACK_DOCKER_SSO       ?= ai-guard-sso-make
STACK_DOCKER_IDP       ?= ai-guard-keycloak-make
STACK_PODMAN_SSO       ?= ai-guard-sso-podman-make
STACK_PODMAN_IDP       ?= ai-guard-keycloak-podman-make
STACK_LOCAL_AI         ?= ai-guard-local-ai
STACK_MYSQL            ?= ai-guard-mysql-make

# Tags d'images locales
CONTROL_IMAGE          ?= agentsandbox-control:local
SSO_CONTROL_IMAGE      ?= agentsandbox-control:local-sso
SSO_IDP_IMAGE          ?= ai-guard-keycloak-demo:local-sso

# Options Jev TypeSafe (uniquement pour docker-local-sqlite-jev)
JEV_URL                ?= https://api.typesafe.ai/v1/systemone
JEV_MODEL              ?= jev-latest
JEV_KEY_FILE           ?=

# Option MySQL 8.4 (digest manifeste SHA-256 64 hex de l'image locale mysql@sha256:...)
MYSQL_IMAGE_DIGEST     ?=

# Répertoires privés (0700) isolés par cible, toujours hors du dépôt Git
CFG_NATIVE_SQLITE      := $(AIGUARD_CONFIG)/native-sqlite
CFG_DOCKER_SQLITE      := $(AIGUARD_CONFIG)/docker-sqlite
CFG_PODMAN_SQLITE      := $(AIGUARD_CONFIG)/podman-sqlite
CFG_DOCKER_SSO         := $(AIGUARD_CONFIG)/docker-sso
CFG_PODMAN_SSO         := $(AIGUARD_CONFIG)/podman-sso
CFG_MYSQL              := $(AIGUARD_CONFIG)/mysql-qa

.PHONY: help check-prereqs check-docker check-podman \
	build-cli build-front build-images-docker build-images-podman \
	native-local-sqlite docker-local-sqlite podman-local-sqlite \
	docker-local-sqlite-rules docker-local-sqlite-jev \
	docker-local-qwen docker-local-sso podman-local-sso \
	docker-local-mysql-tls docker-local-mysql-mtls k8s-preflight \
	diagnose status verify-audit test-quick \
	down-native-local-sqlite down-docker-local-sqlite down-podman-local-sqlite \
	down-docker-local-qwen down-docker-local-sso down-podman-local-sso \
	down-docker-local-mysql down-all

# ---------------------------------------------------------------------------
# Aide interactive détaillée
# ---------------------------------------------------------------------------
help:
	@printf '\n'
	@printf '================================================================================\n'
	@printf '  ai-guard (OVPT) — Environnements de démarrage rapide (post git pull)\n'
	@printf '  Plateforme détectée : %s  |  BUILD_JOBS=%s\n' "$(HOST_LABEL)" "$(BUILD_JOBS)"
	@printf '================================================================================\n\n'
	@printf 'PRÉREQUIS & BUILD (appelés automatiquement par chaque cible up) :\n'
	@printf '  make check-prereqs              Vérifier OS, git, rustc/cargo, node/npm, openssl 3, moteurs\n'
	@printf '  make check-docker               Vérifier Docker + Compose + agentsandbox doctor (docker)\n'
	@printf '  make check-podman               Vérifier Podman + Compose + agentsandbox doctor (podman)\n'
	@printf '  make build-cli                  Compiler les binaires Rust (PROFILE=%s)\n' "$(PROFILE)"
	@printf '  make build-front                Compiler le frontend TypeScript 2026 (front/dist/)\n'
	@printf '  make build-images-docker        Construire les images Docker locales (agentsandbox-control:local)\n'
	@printf '  make build-images-podman        Construire les images Podman locales\n\n'
	@printf 'ENVIRONNEMENTS PRÊTS À TESTER (vérif prérequis -> build -> init -> up -> guide accès) :\n'
	@printf '  make native-local-sqlite        Hôte natif SQLite Store15 + UI 2026 + rust-rules (sans conteneur)\n'
	@printf '  make docker-local-sqlite        Full local Docker + SQLite Store15 (mode nominal V1)\n'
	@printf '  make podman-local-sqlite        Full local Podman rootless + SQLite Store15\n'
	@printf '  make docker-local-sqlite-rules  Docker + SQLite + juge déterministe rust-rules (0 clé API)\n'
	@printf '  make docker-local-sqlite-jev    Docker + SQLite + Jev TypeSafe réel (exige JEV_KEY_FILE=...)\n'
	@printf '  make docker-local-qwen          IA locale conteneurisée Qwen2.5-0.5B (<= 1 Go RAM, port %s)\n' "$(LOCAL_AI_PORT)"
	@printf '  make docker-local-sso           Découverte SSO OIDC Keycloak DEMO sous Docker (loopback)\n'
	@printf '  make podman-local-sso           Découverte SSO OIDC Keycloak DEMO sous Podman (loopback)\n'
	@printf '  make docker-local-mysql-tls     MySQL 8.4 Docker durci TLSv1.3 (REQUIRE SSL, port %s)\n' "$(MYSQL_PORT)"
	@printf '  make docker-local-mysql-mtls    MySQL 8.4 Docker durci mTLS X.509 (REQUIRE X509, port %s)\n' "$(MYSQL_PORT)"
	@printf '  make k8s-preflight              Prévol Kubernetes lecture seule (contexte %s)\n\n' "$(K8S_CONTEXT)"
	@printf 'EXPLOITATION, DIAGNOSTIC & ARRÊT PROPRE (volumes & audits conservés) :\n'
	@printf '  make status                     État des services actifs et sondes /healthz + /api/v1/status\n'
	@printf '  make diagnose                   Diagnostic hors ligne en lecture seule (ai-guard-diagnose)\n'
	@printf '  make verify-audit               Vérifier la chaîne cryptographique SQLite native\n'
	@printf '  make test-quick                 Vérif rapide (cargo fmt, front tsc + 473 tests, release guard)\n'
	@printf '  make down-native-local-sqlite   Arrêter gateway + dashboard natifs\n'
	@printf '  make down-docker-local-sqlite   Arrêter la pile Docker SQLite\n'
	@printf '  make down-podman-local-sqlite   Arrêter la pile Podman SQLite\n'
	@printf '  make down-docker-local-qwen     Arrêter le conteneur IA locale Qwen\n'
	@printf '  make down-docker-local-sso      Arrêter la pile Docker SSO + Keycloak DEMO\n'
	@printf '  make down-podman-local-sso      Arrêter la pile Podman SSO + Keycloak DEMO\n'
	@printf '  make down-docker-local-mysql    Arrêter MySQL 8.4 QA\n'
	@printf '  make down-all                   Arrêter tous les environnements gérés par ce Makefile\n\n'
	@printf 'OPTIONS UTILES (variables surchargeables) :\n'
	@printf '  ALLOW_ROOTFUL=1                 Requis sur Docker Desktop (macOS) ou Docker rootful (Linux)\n'
	@printf '  PROFILE=debug|release           Profil Cargo (défaut: release ; debug plus rapide en dev)\n'
	@printf '  AIGUARD_CONFIG=/chemin/prive    Dossier privé 0700 hors dépôt (défaut: %s)\n' "$(AIGUARD_CONFIG)"
	@printf '  GATEWAY_PORT=8787 DASHBOARD_PORT=4000   Ports loopback publiés\n'
	@printf '  TENANT_ID=%s  OPERATOR_NAME="%s"  OPERATOR_ORG="%s"\n' "$(TENANT_ID)" "$(OPERATOR_NAME)" "$(OPERATOR_ORG)"
	@printf '  PODMAN_ENDPOINT=unix://...      Socket Podman explicite (auto sur macOS, natif sur Linux)\n'
	@printf '  K8S_CONTEXT=docker-desktop      Contexte kubectl ciblé (ex: kind-dev ou minikube sur Linux)\n'
	@printf '  OPENSSL_BIN=/chemin/openssl     Binaire OpenSSL 3+ (auto-détecté Homebrew sur macOS, natif Linux)\n'
	@printf '  JEV_KEY_FILE=/chemin/0600       Fichier clé Bearer TypeSafe (pour docker-local-sqlite-jev)\n'
	@printf '  MYSQL_IMAGE_DIGEST=<64hex>      Digest SHA-256 local mysql@sha256:... (auto-détecté si mysql:8.4 présent)\n\n'
	@printf 'EXEMPLES :\n'
	@printf '  make native-local-sqlite PROFILE=debug\n'
	@printf '  make docker-local-sqlite ALLOW_ROOTFUL=1        # macOS Docker Desktop / Linux rootful\n'
	@printf '  make docker-local-sqlite                        # Linux Docker rootless\n'
	@printf '  make podman-local-sqlite                        # Linux Podman rootless / macOS Podman machine\n'
	@printf '  make docker-local-mysql-tls ALLOW_ROOTFUL=1     # MySQL 8.4 TLSv1.3\n'
	@printf '  make k8s-preflight K8S_CONTEXT=kind-dev         # Exemple Linux kind\n\n'

# ---------------------------------------------------------------------------
# 1. Vérification des prérequis & Builds
# ---------------------------------------------------------------------------
check-prereqs:
	@set -eu; \
	printf '[prereqs] Plateforme : %s (BUILD_JOBS=%s)\n' "$(HOST_LABEL)" "$(BUILD_JOBS)"; \
	for cmd in git cargo rustc; do \
	  command -v "$$cmd" >/dev/null 2>&1 || { printf '[ERREUR] Outil requis manquant : %s\n' "$$cmd" >&2; exit 1; }; \
	done; \
	expected_rust=$$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml | head -n 1); \
	actual_rust=$$(rustc --version); \
	printf '  - rustc  : %s (rust-toolchain.toml : %s)\n' "$$actual_rust" "$$expected_rust"; \
	printf '  - cargo  : %s\n' "$$(cargo --version)"; \
	if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then \
	  printf '  - node   : %s / npm %s\n' "$$(node --version)" "$$(npm --version)"; \
	else \
	  printf '  - node   : absent (requis uniquement pour build-front / native-local-sqlite)\n'; \
	fi; \
	if [ -n "$(OPENSSL_BIN)" ] && [ -x "$(OPENSSL_BIN)" ]; then \
	  printf '  - openssl: %s (%s)\n' "$$("$(OPENSSL_BIN)" version)" "$(OPENSSL_BIN)"; \
	else \
	  printf '  - openssl: absent (OpenSSL 3 requis uniquement pour MySQL QA)\n'; \
	fi; \
	if command -v docker >/dev/null 2>&1; then printf '  - docker : %s\n' "$$(docker --version)"; else printf '  - docker : absent\n'; fi; \
	if [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then \
	  printf '  - podman : %s (%s)' "$$("$(PODMAN_BIN)" --version)" "$(PODMAN_BIN)"; \
	  if [ -n "$(PODMAN_ENDPOINT)" ]; then printf ' (endpoint: %s)' "$(PODMAN_ENDPOINT)"; fi; \
	  printf '\n'; \
	else \
	  printf '  - podman : absent\n'; \
	fi; \
	if command -v kubectl >/dev/null 2>&1; then printf '  - kubectl: présent\n'; else printf '  - kubectl: absent\n'; fi

build-cli: check-prereqs
	@set -eu; \
	printf '[build] Compilation des binaires Rust (%s, --locked)...\n' "$(PROFILE)"; \
	cargo build $(CARGO_PROFILE_FLAG) --locked --bin agentsandbox --bin ai-guard-diagnose; \
	printf '[build] Binaires prêts : %s et %s\n' "$(AIGUARD_BIN)" "$(DIAGNOSE_BIN)"

build-front: check-prereqs
	@set -eu; \
	command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 || { \
	  printf '[ERREUR] node et npm sont requis pour compiler le frontend natif.\n' >&2; exit 1; \
	}; \
	printf '[build] Compilation du frontend TypeScript 2026 (front/dist/)...\n'; \
	if [ ! -d front/node_modules ]; then (cd front && npm ci); fi; \
	(cd front && npm run build); \
	printf '[build] Frontend prêt : %s/front/dist\n' "$(CURDIR)"

check-docker: build-cli
	@set -eu; \
	command -v docker >/dev/null 2>&1 || { printf '[ERREUR] docker introuvable dans le PATH.\n' >&2; exit 1; }; \
	docker compose version >/dev/null 2>&1 || { printf '[ERREUR] docker compose v2 introuvable.\n' >&2; exit 1; }; \
	printf '[prereqs] Diagnostic moteur Docker (agentsandbox doctor)...\n'; \
	"$(AIGUARD_BIN)" doctor --runtime docker $(ROOTFUL_FLAG) || { \
	  printf '\n[AIDE] %s\n' "$(DOCKER_ROOTFUL_HINT)" >&2; \
	  exit 1; \
	}

check-podman: build-cli
	@set -eu; \
	[ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ] || { printf '[ERREUR] podman introuvable (PATH ni /opt/podman/bin/podman).\n' >&2; exit 1; }; \
	"$(PODMAN_BIN)" compose version >/dev/null 2>&1 || { printf '[ERREUR] podman compose introuvable (installez podman-compose ou docker-compose compatible).\n' >&2; exit 1; }; \
	printf '[prereqs] Diagnostic moteur Podman (agentsandbox doctor, %s)...\n' "$(HOST_LABEL)"; \
	"$(AIGUARD_BIN)" doctor --runtime podman $(PODMAN_ENDPOINT_FLAG) $(ROOTFUL_FLAG) || { \
	  if [ "$(HOST_OS)" = "Darwin" ]; then \
	    printf '\n[AIDE] Sur macOS, démarrez `podman machine start` ou passez PODMAN_ENDPOINT=unix:///chemin/podman.sock\n' >&2; \
	  else \
	    printf '\n[AIDE] Sur Linux, vérifiez le service utilisateur : systemctl --user enable --now podman.socket\n' >&2; \
	  fi; \
	  exit 1; \
	}

build-images-docker: check-docker
	@set -eu; \
	printf '[build] Construction des images locales Docker (agentsandbox build)...\n'; \
	"$(AIGUARD_BIN)" build --runtime docker --source . $(ROOTFUL_FLAG)

build-images-podman: check-podman
	@set -eu; \
	printf '[build] Construction des images locales Podman (agentsandbox build)...\n'; \
	"$(AIGUARD_BIN)" build --runtime podman --source . $(PODMAN_PROGRAM_FLAG) $(ROOTFUL_FLAG)

# ---------------------------------------------------------------------------
# 2. Hôte natif SQLite Store15 (sans conteneur — le plus rapide pour tester l'UI & l'API)
# ---------------------------------------------------------------------------
native-local-sqlite: build-cli build-front
	@set -eu; \
	umask 077; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$(CFG_NATIVE_SQLITE)" "$(CFG_NATIVE_SQLITE)/run"; \
	if [ ! -f "$(CFG_NATIVE_SQLITE)/native/closure/manifest.json" ]; then \
	  printf '[init] Initialisation Store15 SQLite natif dans %s/native...\n' "$(CFG_NATIVE_SQLITE)"; \
	  "$(AIGUARD_BIN)" human-sources initialize-native \
	    --output-dir "$(CFG_NATIVE_SQLITE)/native" \
	    --tenant-id "$(TENANT_ID)" \
	    --initial-operator-name "$(OPERATOR_NAME)" \
	    --initial-operator-organization "$(OPERATOR_ORG)" \
	    --initial-operator-capabilities "read-metadata,read-content,export,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,approve-launch,read-memberships,read-configuration,launch-session,send-session-message,approve-egress,stop-session,settle-execution"; \
	else \
	  printf '[init] Store15 natif existant conservé : %s/native\n' "$(CFG_NATIVE_SQLITE)"; \
	fi; \
	for svc in gateway dashboard; do \
	  pidf="$(CFG_NATIVE_SQLITE)/run/$$svc.pid"; \
	  if [ -f "$$pidf" ] && kill -0 "$$(cat "$$pidf")" 2>/dev/null; then \
	    printf '[up] %s déjà actif (PID %s), redémarrage propre...\n' "$$svc" "$$(cat "$$pidf")"; \
	    kill "$$(cat "$$pidf")" 2>/dev/null || true; sleep 1; \
	  fi; \
	done; \
	printf '[up] Démarrage gateway (127.0.0.1:%s) + dashboard (127.0.0.1:%s)...\n' "$(GATEWAY_PORT)" "$(DASHBOARD_PORT)"; \
	nohup "$(AIGUARD_BIN)" gateway \
	  --listen "127.0.0.1:$(GATEWAY_PORT)" \
	  --tenants-file "$(CFG_NATIVE_SQLITE)/native/tenants.json" \
	  --human-sources-manifest "$(CFG_NATIVE_SQLITE)/native/closure/manifest.json" \
	  --human-control-config-revision 1 \
	  --policy "$(CURDIR)/policies/default.json" \
	  --jev-backend rust-rules \
	  >"$(CFG_NATIVE_SQLITE)/run/gateway.log" 2>&1 </dev/null & echo $$! >"$(CFG_NATIVE_SQLITE)/run/gateway.pid"; \
	nohup "$(AIGUARD_BIN)" dashboard \
	  --listen "127.0.0.1:$(DASHBOARD_PORT)" \
	  --upstream "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --human-source-mode owned_sources \
	  --shared-tenants \
	  --front-dir "$(CURDIR)/front/dist" \
	  >"$(CFG_NATIVE_SQLITE)/run/dashboard.log" 2>&1 </dev/null & echo $$! >"$(CFG_NATIVE_SQLITE)/run/dashboard.pid"; \
	i=0; until "$(AIGUARD_BIN)" healthcheck --url "http://127.0.0.1:$(GATEWAY_PORT)/healthz" --url "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" >/dev/null 2>&1; do \
	  i=$$((i + 1)); [ "$$i" -lt 30 ] || { printf '[ERREUR] Échec de démarrage — consultez %s/run/*.log\n' "$(CFG_NATIVE_SQLITE)" >&2; exit 1; }; \
	  sleep 1; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Environnement NATIVE LOCAL SQLITE démarré (Store15 + rust-rules + UI 2026)\n'; \
	printf '================================================================================\n'; \
	printf '  1. Accès Web & API (loopback uniquement) :\n'; \
	printf '     - Dashboard OVPT 2026 : http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)"; \
	printf '     - Gateway API         : http://127.0.0.1:%s\n' "$(GATEWAY_PORT)"; \
	printf '     - Identité publique   : http://127.0.0.1:%s/api/v1/status\n' "$(GATEWAY_PORT)"; \
	printf '\n  2. Jeton opérateur nominatif (16/16 capacités, mode 0600 — jamais affiché ici) :\n'; \
	printf '     - Fichier à lire      : %s/native/closure/initial-operator/credential\n' "$(CFG_NATIVE_SQLITE)"; \
	printf '     - Reçu de création    : %s/native/closure/initial-operator/receipt.json\n' "$(CFG_NATIVE_SQLITE)"; \
	printf '     - Pour le lire        : cat "%s/native/closure/initial-operator/credential"\n' "$(CFG_NATIVE_SQLITE)"; \
	printf '       -> Coller ce jeton sur http://127.0.0.1:%s ("Jeton d’accès personnel")\n' "$(DASHBOARD_PORT)"; \
	printf '\n  3. Commandes de vérification & journaux :\n'; \
	printf '     - Vérifier l’audit    : make verify-audit AIGUARD_CONFIG=%s\n' "$(AIGUARD_CONFIG)"; \
	printf '     - Diagnostic          : "%s" --tenants-file "%s/native/tenants.json"\n' "$(DIAGNOSE_BIN)" "$(CFG_NATIVE_SQLITE)"; \
	printf '     - Logs locaux         : tail -f "%s/run/gateway.log" "%s/run/dashboard.log"\n' "$(CFG_NATIVE_SQLITE)" "$(CFG_NATIVE_SQLITE)"; \
	printf '\n  4. Arrêt propre (conserve la base SQLite) :\n'; \
	printf '     - make down-native-local-sqlite\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 3. Full local Docker + SQLite (mode nominal V1 via agentsandbox up)
# ---------------------------------------------------------------------------
docker-local-sqlite: build-images-docker
	@set -eu; \
	umask 077; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)"; \
	if [ ! -d "$(CFG_DOCKER_SQLITE)" ]; then \
	  printf '[init] Préparation du répertoire privé %s (agentsandbox init)...\n' "$(CFG_DOCKER_SQLITE)"; \
	  "$(AIGUARD_BIN)" init --config-dir "$(CFG_DOCKER_SQLITE)"; \
	fi; \
	if [ ! -d "$(CFG_DOCKER_SQLITE)/native-local" ]; then \
	  printf '[up] Première initialisation + démarrage pile Docker (%s)...\n' "$(STACK_DOCKER_SQLITE)"; \
	  "$(AIGUARD_BIN)" up --runtime docker --source . \
	    --config-dir "$(CFG_DOCKER_SQLITE)" \
	    --stack-name "$(STACK_DOCKER_SQLITE)" \
	    --gateway-port "$(GATEWAY_PORT)" \
	    --dashboard-port "$(DASHBOARD_PORT)" \
	    --initialize-new \
	    --initial-operator-name "$(OPERATOR_NAME)" \
	    --initial-operator-organization "$(OPERATOR_ORG)" \
	    $(ROOTFUL_FLAG); \
	else \
	  printf '[up] Réouverture sûre de la pile Docker existante (%s)...\n' "$(STACK_DOCKER_SQLITE)"; \
	  "$(AIGUARD_BIN)" up --runtime docker --source . \
	    --config-dir "$(CFG_DOCKER_SQLITE)" \
	    --stack-name "$(STACK_DOCKER_SQLITE)" \
	    --gateway-port "$(GATEWAY_PORT)" \
	    --dashboard-port "$(DASHBOARD_PORT)" \
	    $(ROOTFUL_FLAG); \
	fi; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Environnement DOCKER LOCAL SQLITE démarré (projet: %s)\n' "$(STACK_DOCKER_SQLITE)"; \
	printf '================================================================================\n'; \
	printf '  1. Accès Web & API :\n'; \
	printf '     - Dashboard OVPT 2026 : http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)"; \
	printf '     - Gateway API         : http://127.0.0.1:%s\n' "$(GATEWAY_PORT)"; \
	printf '     - Statut & santé      : http://127.0.0.1:%s/api/v1/status\n' "$(GATEWAY_PORT)"; \
	printf '\n  2. Jeton opérateur initial (mode 0600 — jamais affiché ici) :\n'; \
	printf '     - Fichier à lire      : %s/native-local/credential\n' "$(CFG_DOCKER_SQLITE)"; \
	printf '     - Plan d’installation : %s/native-local/request.json\n' "$(CFG_DOCKER_SQLITE)"; \
	printf '     - Pour le lire        : cat "%s/native-local/credential"\n' "$(CFG_DOCKER_SQLITE)"; \
	printf '       -> Note: l’opérateur initial créé par `up` démarre en lecture métadonnées.\n'; \
	printf '\n  3. Vérifications & supervision Docker :\n'; \
	printf '     - Diagnostic          : "%s" --config-dir "%s"\n' "$(DIAGNOSE_BIN)" "$(CFG_DOCKER_SQLITE)"; \
	printf '     - État conteneurs     : docker compose -p "%s" -f deploy/docker/compose.yaml ps\n' "$(STACK_DOCKER_SQLITE)"; \
	printf '     - Logs gateway        : docker compose -p "%s" -f deploy/docker/compose.yaml logs -f gateway\n' "$(STACK_DOCKER_SQLITE)"; \
	printf '\n  4. Arrêt propre (conserve le volume audit_data) :\n'; \
	printf '     - make down-docker-local-sqlite\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 4. Full local Podman rootless + SQLite (macOS Podman Machine & Linux natif)
# ---------------------------------------------------------------------------
podman-local-sqlite: build-images-podman
	@set -eu; \
	umask 077; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)"; \
	if [ ! -d "$(CFG_PODMAN_SQLITE)" ]; then \
	  printf '[init] Préparation du répertoire privé %s (agentsandbox init)...\n' "$(CFG_PODMAN_SQLITE)"; \
	  "$(AIGUARD_BIN)" init --config-dir "$(CFG_PODMAN_SQLITE)"; \
	fi; \
	if [ ! -d "$(CFG_PODMAN_SQLITE)/native-local" ]; then \
	  printf '[up] Première initialisation + démarrage pile Podman (%s)...\n' "$(STACK_PODMAN_SQLITE)"; \
	  "$(AIGUARD_BIN)" up --runtime podman --source . \
	    $(PODMAN_PROGRAM_FLAG) \
	    --config-dir "$(CFG_PODMAN_SQLITE)" \
	    --stack-name "$(STACK_PODMAN_SQLITE)" \
	    --gateway-port "$(GATEWAY_PORT)" \
	    --dashboard-port "$(DASHBOARD_PORT)" \
	    --initialize-new \
	    --initial-operator-name "$(OPERATOR_NAME)" \
	    --initial-operator-organization "$(OPERATOR_ORG)" \
	    $(ROOTFUL_FLAG); \
	else \
	  printf '[up] Réouverture sûre de la pile Podman existante (%s)...\n' "$(STACK_PODMAN_SQLITE)"; \
	  "$(AIGUARD_BIN)" up --runtime podman --source . \
	    $(PODMAN_PROGRAM_FLAG) \
	    --config-dir "$(CFG_PODMAN_SQLITE)" \
	    --stack-name "$(STACK_PODMAN_SQLITE)" \
	    --gateway-port "$(GATEWAY_PORT)" \
	    --dashboard-port "$(DASHBOARD_PORT)" \
	    $(ROOTFUL_FLAG); \
	fi; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Environnement PODMAN LOCAL SQLITE démarré (projet: %s, %s)\n' "$(STACK_PODMAN_SQLITE)" "$(HOST_LABEL)"; \
	printf '================================================================================\n'; \
	printf '  1. Accès Web & API :\n'; \
	printf '     - Dashboard OVPT 2026 : http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)"; \
	printf '     - Gateway API         : http://127.0.0.1:%s\n' "$(GATEWAY_PORT)"; \
	printf '\n  2. Jeton opérateur initial (mode 0600) :\n'; \
	printf '     - Fichier à lire      : %s/native-local/credential\n' "$(CFG_PODMAN_SQLITE)"; \
	printf '     - Pour le lire        : cat "%s/native-local/credential"\n' "$(CFG_PODMAN_SQLITE)"; \
	printf '\n  3. Vérifications & arrêt propre :\n'; \
	printf '     - Diagnostic          : "%s" --config-dir "%s"\n' "$(DIAGNOSE_BIN)" "$(CFG_PODMAN_SQLITE)"; \
	printf '     - État conteneurs     : podman compose -p "%s" -f deploy/podman/compose.yaml ps\n' "$(STACK_PODMAN_SQLITE)"; \
	printf '     - Arrêt propre        : make down-podman-local-sqlite\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 5. Docker + SQLite + moteur Jev Rust déterministe (rust-rules, 0 clé API, 0 egress)
# ---------------------------------------------------------------------------
docker-local-sqlite-rules: docker-local-sqlite
	@set -eu; \
	printf '[up] Application de l’overlay rust-rules (0 clé API, 0 egress réseau)...\n'; \
	AGENTSANDBOX_CONFIG_DIR="$(CFG_DOCKER_SQLITE)" \
	AI_GUARD_CONTROL_IMAGE="$(CONTROL_IMAGE)" \
	AI_GUARD_GATEWAY_PORT="$(GATEWAY_PORT)" \
	AI_GUARD_DASHBOARD_PORT="$(DASHBOARD_PORT)" \
	docker compose -p "$(STACK_DOCKER_SQLITE)" \
	  -f deploy/docker/compose.yaml \
	  -f deploy/docker/compose.jev-rules.example.yaml \
	  up -d --no-build --pull never gateway dashboard ingress; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Overlay JEV RUST-RULES activé sur %s\n' "$(STACK_DOCKER_SQLITE)"; \
	printf '================================================================================\n'; \
	printf '  - Dashboard / Gateway : http://127.0.0.1:%s  /  http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)" "$(GATEWAY_PORT)"; \
	printf '  - Jeton opérateur     : %s/native-local/credential\n' "$(CFG_DOCKER_SQLITE)"; \
	printf '  - Moteur actif        : rust-rules (déterministe hors ligne, sans LLM ni egress)\n'; \
	printf '  - Arrêt propre        : make down-docker-local-sqlite\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 6. Docker + SQLite + Jev TypeSafe réel (exige JEV_KEY_FILE privé 0600)
# ---------------------------------------------------------------------------
docker-local-sqlite-jev: docker-local-sqlite
	@set -eu; \
	if [ -z "$(JEV_KEY_FILE)" ] || [ ! -f "$(JEV_KEY_FILE)" ]; then \
	  printf '[ERREUR] Fournissez un fichier clé privé (mode 0600) via JEV_KEY_FILE=/chemin/jev.key\n' >&2; \
	  printf '         Exemple : make docker-local-sqlite-jev ALLOW_ROOTFUL=1 JEV_KEY_FILE=$$HOME/.secrets/jev.key\n' >&2; \
	  exit 1; \
	fi; \
	printf '[init] Projection sécurisée de mounted-secrets/jev (0444 dans dossier privé 0700)...\n'; \
	install -m 0444 "$(JEV_KEY_FILE)" "$(CFG_DOCKER_SQLITE)/mounted-secrets/jev"; \
	printf '[up] Application de l’overlay Jev TypeSafe (%s, modèle %s)...\n' "$(JEV_URL)" "$(JEV_MODEL)"; \
	AGENTSANDBOX_CONFIG_DIR="$(CFG_DOCKER_SQLITE)" \
	AI_GUARD_CONTROL_IMAGE="$(CONTROL_IMAGE)" \
	AI_GUARD_GATEWAY_PORT="$(GATEWAY_PORT)" \
	AI_GUARD_DASHBOARD_PORT="$(DASHBOARD_PORT)" \
	JEV_URL="$(JEV_URL)" \
	JEV_MODEL="$(JEV_MODEL)" \
	docker compose -p "$(STACK_DOCKER_SQLITE)" \
	  -f deploy/docker/compose.yaml \
	  -f deploy/docker/compose.jev.example.yaml \
	  up -d --no-build --pull never gateway dashboard ingress; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Overlay JEV TYPESAFE activé sur %s\n' "$(STACK_DOCKER_SQLITE)"; \
	printf '================================================================================\n'; \
	printf '  - Dashboard / Gateway : http://127.0.0.1:%s  /  http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)" "$(GATEWAY_PORT)"; \
	printf '  - Endpoint Jev        : %s (modèle demandé : %s)\n' "$(JEV_URL)" "$(JEV_MODEL)"; \
	printf '  - Secret projeté      : %s/mounted-secrets/jev (gateway uniquement, jamais dans workers)\n' "$(CFG_DOCKER_SQLITE)"; \
	printf '  - Jeton opérateur     : %s/native-local/credential\n' "$(CFG_DOCKER_SQLITE)"; \
	printf '  - Attention           : le gateway dispose d’un egress HTTPS vers Jev (coût API fournisseur)\n'; \
	printf '  - Arrêt propre        : make down-docker-local-sqlite\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 7. IA locale conteneurisée (Qwen2.5-0.5B-Instruct Q4_K_M, <= 1 Go RAM)
# ---------------------------------------------------------------------------
docker-local-qwen: build-images-docker
	@set -eu; \
	printf '[build] Validation et construction de l’image IA locale Qwen2.5-0.5B (~491 Mo au 1er build)...\n'; \
	docker compose --env-file .env.exemple.local-qwen -p "$(STACK_LOCAL_AI)" -f deploy/local-ai/compose.yaml config --quiet; \
	docker compose --env-file .env.exemple.local-qwen -p "$(STACK_LOCAL_AI)" -f deploy/local-ai/compose.yaml build model; \
	printf '[up] Démarrage Qwen2.5-0.5B + relais loopback 127.0.0.1:%s...\n' "$(LOCAL_AI_PORT)"; \
	AI_GUARD_CONTROL_IMAGE="$(CONTROL_IMAGE)" AI_GUARD_LOCAL_AI_PORT="$(LOCAL_AI_PORT)" \
	docker compose --env-file .env.exemple.local-qwen -p "$(STACK_LOCAL_AI)" -f deploy/local-ai/compose.yaml up --no-build -d; \
	printf '[up] Attente du healthcheck du modèle (jusqu’à 90s au démarrage à froid)...\n'; \
	i=0; until "$(AIGUARD_BIN)" healthcheck --url "http://127.0.0.1:$(LOCAL_AI_PORT)/health" >/dev/null 2>&1; do \
	  i=$$((i + 1)); [ "$$i" -lt 45 ] || { printf '[ERREUR] Modèle local non prêt — vérifiez docker compose -p %s -f deploy/local-ai/compose.yaml ps\n' "$(STACK_LOCAL_AI)" >&2; exit 1; }; \
	  sleep 2; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] IA LOCALE QWEN2.5-0.5B démarrée (<= 1 Go RAM, 0 clé API)\n'; \
	printf '================================================================================\n'; \
	printf '  1. Endpoints loopback :\n'; \
	printf '     - Santé        : http://127.0.0.1:%s/health\n' "$(LOCAL_AI_PORT)"; \
	printf '     - API OpenAI   : http://127.0.0.1:%s/v1/chat/completions (modèle: qwen2.5-0.5b-q4km)\n' "$(LOCAL_AI_PORT)"; \
	printf '\n  2. Test rapide borné (prompt public synthétique) :\n'; \
	printf '     curl -sf --max-time 30 http://127.0.0.1:%s/v1/chat/completions \\\n' "$(LOCAL_AI_PORT)"; \
	printf '       -H "Content-Type: application/json" \\\n'; \
	printf '       -d '\''{"model":"qwen2.5-0.5b-q4km","messages":[{"role":"user","content":"Say ok"}],"max_tokens":16,"temperature":0}'\''\n'; \
	printf '\n  3. Raccorder en juge local sur un gateway natif :\n'; \
	printf '     --jev-backend local-openai --jev-local-url http://127.0.0.1:%s/v1/chat/completions --jev-local-model qwen2.5-0.5b-q4km --jev-allow-local-http\n' "$(LOCAL_AI_PORT)"; \
	printf '     (Un Allow local reste consultatif et devient Review effectif.)\n'; \
	printf '\n  4. Arrêt propre : make down-docker-local-qwen\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 8. Découverte SSO OIDC Keycloak DEMO (Docker & Podman, loopback uniquement)
# ---------------------------------------------------------------------------
docker-local-sso: check-docker
	@set -eu; \
	umask 077; \
	if ! grep -q "$(SSO_IDP_HOST)" /etc/hosts 2>/dev/null; then \
	  printf '[AVERTISSEMENT] "%s" n’apparaît pas dans /etc/hosts.\n' "$(SSO_IDP_HOST)"; \
	  printf '                Ajoutez "127.0.0.1 %s" à /etc/hosts avant de vous connecter depuis le navigateur.\n' "$(SSO_IDP_HOST)"; \
	fi; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$(CFG_DOCKER_SSO)"; \
	printf '[build] Construction des images locales SSO (%s et %s, jobs=%s)...\n' "$(SSO_CONTROL_IMAGE)" "$(SSO_IDP_IMAGE)" "$(BUILD_JOBS)"; \
	docker build --build-arg CARGO_BUILD_JOBS="$(BUILD_JOBS)" -f images/control.Dockerfile -t "$(SSO_CONTROL_IMAGE)" .; \
	docker build -f deploy/keycloak-demo/Dockerfile -t "$(SSO_IDP_IMAGE)" deploy/keycloak-demo; \
	envf="$(CFG_DOCKER_SSO)/sso.env"; \
	if [ ! -f "$$envf" ]; then cp .env.exemple.local-keycloak-sso "$$envf"; chmod 0600 "$$envf"; fi; \
	printf '[up] Démarrage de Keycloak DEMO (projet %s)...\n' "$(STACK_DOCKER_IDP)"; \
	docker compose --env-file "$$envf" -p "$(STACK_DOCKER_IDP)" -f deploy/keycloak-demo/compose.yaml --profile keycloak-demo-http \
	  up -d --no-build --pull never keycloak-demo keycloak-demo-ingress; \
	id_net=$$(docker network ls --filter "label=com.docker.compose.project=$(STACK_DOCKER_IDP)" --filter "label=com.docker.compose.network=identity_demo" --format '{{.Name}}' | head -n 1); \
	[ -n "$$id_net" ] || { printf '[ERREUR] Réseau interne identity_demo introuvable pour %s\n' "$(STACK_DOCKER_IDP)" >&2; exit 1; }; \
	printf '[init] Réseau interne d’identité résolu : %s\n' "$$id_net"; \
	if [ ! -f "$(CFG_DOCKER_SSO)/.prepared" ]; then \
	  printf '[init] Préparation initiale Store15 + AuthLedger5 (setup prepare --demo-defaults)...\n'; \
	  AI_GUARD_SSO_IDENTITY_NETWORK="$$id_net" docker compose --env-file "$$envf" -p "$(STACK_DOCKER_SSO)" -f deploy/docker/compose.sso.yaml config --quiet; \
	  AI_GUARD_SSO_IDENTITY_NETWORK="$$id_net" docker compose --env-file "$$envf" -p "$(STACK_DOCKER_SSO)" -f deploy/docker/compose.sso.yaml --profile sso-prepare \
	    run --no-deps --pull never -T setup setup prepare --input - --output-dir /data/installation --demo-defaults < docs/setup/sso/examples/local-demo.json; \
	  printf 'prepared\n' >"$(CFG_DOCKER_SSO)/.prepared"; \
	else \
	  printf '[init] Volume SSO déjà préparé — réouverture directe (sans relancer setup prepare).\n'; \
	fi; \
	printf '[up] Démarrage ai-guard SSO (gateway + dashboard + ingress)...\n'; \
	AI_GUARD_SSO_IDENTITY_NETWORK="$$id_net" docker compose --env-file "$$envf" -p "$(STACK_DOCKER_SSO)" -f deploy/docker/compose.sso.yaml \
	  up -d --no-build --pull never gateway dashboard ingress; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Environnement DOCKER LOCAL SSO KEYCLOAK (DEMO LOOPBACK) démarré\n'; \
	printf '================================================================================\n'; \
	printf '  1. Prérequis DNS hôte (si non fait) :\n'; \
	printf '     - Résoudre %s -> 127.0.0.1 (ex: /etc/hosts)\n' "$(SSO_IDP_HOST)"; \
	printf '\n  2. URLs d’accès :\n'; \
	printf '     - Dashboard OVPT 2026 (bouton SSO) : http://127.0.0.1:4000\n'; \
	printf '     - Gateway API                      : http://127.0.0.1:8787\n'; \
	printf '     - Issuer OIDC                      : http://%s:%s/realms/ai-guard-demo\n' "$(SSO_IDP_HOST)" "$(SSO_IDP_PORT)"; \
	printf '     - Console Admin Keycloak DEMO      : http://%s:%s/admin/\n' "$(SSO_IDP_HOST)" "$(SSO_IDP_PORT)"; \
	printf '\n  3. Comptes publics du realm de DÉMONSTRATION uniquement (loopback) :\n'; \
	printf '     - admin-ai-guard / admin-ai-guard  -> Rôle applicatif admin (Vue 360° & administration)\n'; \
	printf '     - user-1         / user-1          -> Compte personnel (sans rôle admin)\n'; \
	printf '     - user-2         / user-2          -> Compte personnel distinct (test d’isolation)\n'; \
	printf '     - admin          / admin           -> Admin realm master Keycloak uniquement (aucun accès ai-guard)\n'; \
	printf '\n  4. Diagnostic & arrêt propre :\n'; \
	printf '     - Réseau identité : %s  |  Env : %s\n' "$$id_net" "$$envf"; \
	printf '     - Arrêt propre    : make down-docker-local-sso\n'; \
	printf '================================================================================\n\n'

podman-local-sso: check-podman
	@set -eu; \
	umask 077; \
	if ! grep -q "$(SSO_IDP_HOST)" /etc/hosts 2>/dev/null; then \
	  printf '[AVERTISSEMENT] Ajoutez "127.0.0.1 %s" à /etc/hosts avant connexion navigateur.\n' "$(SSO_IDP_HOST)"; \
	fi; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$(CFG_PODMAN_SSO)"; \
	"$(PODMAN_BIN)" build --build-arg CARGO_BUILD_JOBS="$(BUILD_JOBS)" -f images/control.Dockerfile -t "$(SSO_CONTROL_IMAGE)" .; \
	"$(PODMAN_BIN)" build -f deploy/keycloak-demo/Dockerfile -t "$(SSO_IDP_IMAGE)" deploy/keycloak-demo; \
	envf="$(CFG_PODMAN_SSO)/sso.env"; \
	if [ ! -f "$$envf" ]; then cp .env.exemple.local-keycloak-sso "$$envf"; chmod 0600 "$$envf"; fi; \
	"$(PODMAN_BIN)" compose --env-file "$$envf" -p "$(STACK_PODMAN_IDP)" -f deploy/keycloak-demo/compose.yaml --profile keycloak-demo-http \
	  up -d --no-build --pull never keycloak-demo keycloak-demo-ingress; \
	id_net=$$("$(PODMAN_BIN)" network ls --filter "label=com.docker.compose.project=$(STACK_PODMAN_IDP)" --format '{{.Name}}' | grep 'identity_demo' | head -n 1); \
	[ -n "$$id_net" ] || { printf '[ERREUR] Réseau interne identity_demo introuvable sous Podman pour %s\n' "$(STACK_PODMAN_IDP)" >&2; exit 1; }; \
	if [ ! -f "$(CFG_PODMAN_SSO)/.prepared" ]; then \
	  AI_GUARD_SSO_IDENTITY_NETWORK="$$id_net" "$(PODMAN_BIN)" compose --env-file "$$envf" -p "$(STACK_PODMAN_SSO)" -f deploy/podman/compose.sso.yaml --profile sso-prepare \
	    run --no-deps --pull never -T setup setup prepare --input - --output-dir /data/installation --demo-defaults < docs/setup/sso/examples/local-demo.json; \
	  printf 'prepared\n' >"$(CFG_PODMAN_SSO)/.prepared"; \
	fi; \
	AI_GUARD_SSO_IDENTITY_NETWORK="$$id_net" "$(PODMAN_BIN)" compose --env-file "$$envf" -p "$(STACK_PODMAN_SSO)" -f deploy/podman/compose.sso.yaml \
	  up -d --no-build --pull never gateway dashboard ingress; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Environnement PODMAN LOCAL SSO KEYCLOAK (DEMO LOOPBACK) démarré\n'; \
	printf '================================================================================\n'; \
	printf '  - Dashboard OVPT 2026 : http://127.0.0.1:4000  |  Gateway : http://127.0.0.1:8787\n'; \
	printf '  - Keycloak DEMO       : http://%s:%s/admin/ (admin-ai-guard, user-1, user-2)\n' "$(SSO_IDP_HOST)" "$(SSO_IDP_PORT)"; \
	printf '  - Arrêt propre        : make down-podman-local-sso\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 9. MySQL 8.4 Docker durci (TLSv1.3 mot de passe / mTLS X.509 — tests/e2e/mysql)
# ---------------------------------------------------------------------------
$(CFG_MYSQL)/.pki-ready:
	@set -eu; \
	ossl="$(OPENSSL_BIN)"; \
	if [ -z "$$ossl" ] || [ ! -x "$$ossl" ]; then \
	  printf '[ERREUR] OpenSSL 3+ requis pour générer la PKI locale de test MySQL.\n' >&2; \
	  if [ "$(HOST_OS)" = "Darwin" ]; then printf '         macOS : brew install openssl@3\n' >&2; else printf '         Linux : installez le paquet openssl (>= 3.0)\n' >&2; fi; \
	  exit 1; \
	fi; \
	ver=$$("$$ossl" version 2>/dev/null || true); \
	case "$$ver" in \
	  "OpenSSL 3."*) ;; \
	  *) \
	    printf '[ERREUR] OpenSSL 3+ requis (détecté : %s via %s).\n' "$$ver" "$$ossl" >&2; \
	    if [ "$(HOST_OS)" = "Darwin" ]; then \
	      printf '         macOS livre LibreSSL par défaut ; installez Homebrew OpenSSL 3 (`brew install openssl@3`) ou passez OPENSSL_BIN=/chemin/openssl\n' >&2; \
	    fi; \
	    exit 1 ;; \
	esac; \
	umask 077; \
	qa="$(CFG_MYSQL)"; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$$qa" "$$qa/ca" "$$qa/password" "$$qa/mtls" "$$qa/client"; \
	printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$$qa/req.cnf"; \
	"$$ossl" req -config "$$qa/req.cnf" -x509 -newkey rsa:3072 -sha256 -days 7 -noenc \
	  -subj "/CN=ai-guard MySQL Local QA" -keyout "$$qa/ca/ca.key" -out "$$qa/ca/ca.pem" \
	  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1; \
	for pair in "password:mysql-password" "mtls:mysql-mtls"; do \
	  prof=$${pair%%:*}; cn=$${pair##*:}; \
	  "$$ossl" req -config "$$qa/req.cnf" -new -newkey rsa:2048 -sha256 -noenc -subj "/CN=$$cn" \
	    -keyout "$$qa/$$prof/server.key" -out "$$qa/$$prof/server.csr" >/dev/null 2>&1; \
	  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,DNS:%s\n' "$$cn" > "$$qa/$$prof/server.ext"; \
	  "$$ossl" x509 -req -in "$$qa/$$prof/server.csr" -CA "$$qa/ca/ca.pem" -CAkey "$$qa/ca/ca.key" -CAcreateserial -days 3 -sha256 \
	    -extfile "$$qa/$$prof/server.ext" -out "$$qa/$$prof/server.pem" >/dev/null 2>&1; \
	  "$$ossl" rand -hex 24 > "$$qa/$$prof/root.password"; \
	  "$$ossl" rand -hex 24 > "$$qa/$$prof/probe.password"; \
	  chmod 0444 "$$qa/$$prof/server.pem" "$$qa/$$prof/server.key" "$$qa/$$prof/root.password" "$$qa/$$prof/probe.password"; \
	done; \
	"$$ossl" req -config "$$qa/req.cnf" -new -newkey rsa:2048 -sha256 -noenc -subj "/CN=qa-probe" \
	  -keyout "$$qa/client/probe.key" -out "$$qa/client/probe.csr" >/dev/null 2>&1; \
	printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n' > "$$qa/client/probe.ext"; \
	"$$ossl" x509 -req -in "$$qa/client/probe.csr" -CA "$$qa/ca/ca.pem" -CAkey "$$qa/ca/ca.key" -CAcreateserial -days 3 -sha256 \
	  -extfile "$$qa/client/probe.ext" -out "$$qa/client/probe.pem" >/dev/null 2>&1; \
	chmod 0444 "$$qa/ca/ca.pem"; \
	chmod 0600 "$$qa/client/probe.key" "$$qa/client/probe.pem"; \
	printf 'ready\n' > "$$qa/.pki-ready"

docker-local-mysql-tls: check-docker $(CFG_MYSQL)/.pki-ready
	@set -eu; \
	digest="$(MYSQL_IMAGE_DIGEST)"; \
	if [ -z "$$digest" ]; then \
	  digest=$$(docker inspect --format '{{index .RepoDigests 0}}' mysql:8.4 2>/dev/null | sed -n 's/.*@sha256:\([0-9a-f]\{64\}\)$$/\1/p' || true); \
	fi; \
	if [ -z "$$digest" ]; then \
	  digest=$$(docker images --digests --format '{{.Repository}} {{.Digest}}' mysql 2>/dev/null | awk '$$2 ~ /^sha256:[0-9a-f]{64}$$/ {sub(/^sha256:/, "", $$2); print $$2; exit}'); \
	fi; \
	if [ -z "$$digest" ]; then \
	  printf '[ERREUR] Aucune image mysql@sha256:<digest> trouvée localement (pull_policy: never).\n' >&2; \
	  printf '         Exécutez une fois `docker pull mysql:8.4` puis relancez (ou passez MYSQL_IMAGE_DIGEST=<64hex>).\n' >&2; \
	  printf '         Guide détaillé : tests/e2e/mysql/README.md\n' >&2; \
	  exit 1; \
	fi; \
	printf '[up] Démarrage MySQL 8.4 TLSv1.3 (REQUIRE SSL) sur 127.0.0.1:%s...\n' "$(MYSQL_PORT)"; \
	QA_MYSQL_PRIVATE_DIR="$(CFG_MYSQL)" QA_MYSQL_PROJECT="$(STACK_MYSQL)" QA_MYSQL_PORT="$(MYSQL_PORT)" QA_MYSQL_IMAGE_DIGEST="$$digest" \
	  docker compose -p "$(STACK_MYSQL)" -f tests/e2e/mysql/compose.yaml --profile mysql-password up -d mysql-password; \
	i=0; until (nc -z 127.0.0.1 "$(MYSQL_PORT)" >/dev/null 2>&1 || python3 -c "import socket; socket.create_connection(('127.0.0.1', $(MYSQL_PORT)), 1).close()" >/dev/null 2>&1); do \
	  i=$$((i + 1)); [ "$$i" -lt 60 ] || { printf '[ERREUR] MySQL non joignable sur 127.0.0.1:%s\n' "$(MYSQL_PORT)" >&2; exit 1; }; \
	  sleep 1; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] MySQL 8.4 Docker TLSv1.3 (REQUIRE SSL) prêt sur 127.0.0.1:%s\n' "$(MYSQL_PORT)"; \
	printf '================================================================================\n'; \
	printf '  - Hôte / Port TCP     : localhost:%s (TLS obligatoire, 0 connexion en clair)\n' "$(MYSQL_PORT)"; \
	printf '  - Compte QA           : qa_probe  |  CA publique : %s/ca/ca.pem\n' "$(CFG_MYSQL)"; \
	printf '  - Mot de passe (0444) : %s/password/probe.password (jamais affiché ici)\n' "$(CFG_MYSQL)"; \
	printf '  - Limites V1 MySQL    : pas d’OIDC sur tenant MySQL, pas de rétention offline, 2/18 opérations UI\n'; \
	printf '  - Arrêt propre        : make down-docker-local-mysql\n'; \
	printf '================================================================================\n\n'

docker-local-mysql-mtls: check-docker $(CFG_MYSQL)/.pki-ready
	@set -eu; \
	digest="$(MYSQL_IMAGE_DIGEST)"; \
	if [ -z "$$digest" ]; then \
	  digest=$$(docker inspect --format '{{index .RepoDigests 0}}' mysql:8.4 2>/dev/null | sed -n 's/.*@sha256:\([0-9a-f]\{64\}\)$$/\1/p' || true); \
	fi; \
	if [ -z "$$digest" ]; then \
	  digest=$$(docker images --digests --format '{{.Repository}} {{.Digest}}' mysql 2>/dev/null | awk '$$2 ~ /^sha256:[0-9a-f]{64}$$/ {sub(/^sha256:/, "", $$2); print $$2; exit}'); \
	fi; \
	if [ -z "$$digest" ]; then \
	  printf '[ERREUR] Aucune image mysql@sha256:<digest> trouvée localement. Lancez `docker pull mysql:8.4` ou passez MYSQL_IMAGE_DIGEST=<64hex>.\n' >&2; \
	  exit 1; \
	fi; \
	printf '[up] Démarrage MySQL 8.4 mTLS X.509 (REQUIRE X509) sur 127.0.0.1:%s...\n' "$(MYSQL_PORT)"; \
	QA_MYSQL_PRIVATE_DIR="$(CFG_MYSQL)" QA_MYSQL_PROJECT="$(STACK_MYSQL)" QA_MYSQL_PORT="$(MYSQL_PORT)" QA_MYSQL_IMAGE_DIGEST="$$digest" \
	  docker compose -p "$(STACK_MYSQL)" -f tests/e2e/mysql/compose.yaml --profile mysql-mtls up -d mysql-mtls; \
	i=0; until (nc -z 127.0.0.1 "$(MYSQL_PORT)" >/dev/null 2>&1 || python3 -c "import socket; socket.create_connection(('127.0.0.1', $(MYSQL_PORT)), 1).close()" >/dev/null 2>&1); do \
	  i=$$((i + 1)); [ "$$i" -lt 60 ] || { printf '[ERREUR] MySQL mTLS non joignable sur 127.0.0.1:%s\n' "$(MYSQL_PORT)" >&2; exit 1; }; \
	  sleep 1; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] MySQL 8.4 Docker mTLS X.509 (REQUIRE X509) prêt sur 127.0.0.1:%s\n' "$(MYSQL_PORT)"; \
	printf '================================================================================\n'; \
	printf '  - Hôte / Port TCP     : localhost:%s (TLSv1.3 + certificat client X.509 obligatoires)\n' "$(MYSQL_PORT)"; \
	printf '  - CA publique         : %s/ca/ca.pem\n' "$(CFG_MYSQL)"; \
	printf '  - Certificat client   : %s/client/probe.pem  |  Clé privée : %s/client/probe.key\n' "$(CFG_MYSQL)" "$(CFG_MYSQL)"; \
	printf '  - Mot de passe        : %s/mtls/probe.password\n' "$(CFG_MYSQL)"; \
	printf '  - Limites V1 MySQL    : pas d’OIDC sur tenant MySQL, pas de rétention offline, 2/18 opérations UI\n'; \
	printf '  - Arrêt propre        : make down-docker-local-mysql\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 10. Prévol Kubernetes lecture seule (macOS docker-desktop / Linux kind|minikube)
# ---------------------------------------------------------------------------
k8s-preflight: build-cli
	@set -eu; \
	command -v kubectl >/dev/null 2>&1 || { printf '[ERREUR] kubectl introuvable dans le PATH.\n' >&2; exit 1; }; \
	ctx=$$(kubectl config current-context 2>/dev/null || true); \
	printf '[k8s] Contexte kubectl courant : %s (attendu : %s)\n' "$${ctx:-<aucun>}" "$(K8S_CONTEXT)"; \
	if [ "$$ctx" != "$(K8S_CONTEXT)" ]; then \
	  printf '[AVERTISSEMENT] Contexte différent de "%s" — arrêt préventif sans toucher le cluster.\n' "$(K8S_CONTEXT)"; \
	  printf '                Pour cibler explicitement un autre contexte local (ex: kind/minikube sur Linux), passez K8S_CONTEXT=<contexte>.\n'; \
	  exit 1; \
	fi; \
	kubectl --context "$(K8S_CONTEXT)" version --short 2>/dev/null || kubectl --context "$(K8S_CONTEXT)" version; \
	kubectl --context "$(K8S_CONTEXT)" get nodes -o wide; \
	kubectl --context "$(K8S_CONTEXT)" get storageclasses; \
	kubectl --context "$(K8S_CONTEXT)" get csidrivers; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Prévol Kubernetes lecture seule terminé sur "%s" (0 objet créé)\n' "$(K8S_CONTEXT)"; \
	printf '================================================================================\n'; \
	printf '  - Recette locale Docker Desktop : deploy/kubernetes/docker-desktop/README.fr.md\n'; \
	printf '  - Limite V1 explicite           : lancement worker Mode 1 K8s hors V1 (execution_available=false).\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 11. Diagnostic, Statut, Vérification d'audit & Tests rapides
# ---------------------------------------------------------------------------
diagnose: build-cli
	@set -eu; \
	found=0; \
	if [ -f "$(CFG_NATIVE_SQLITE)/native/tenants.json" ]; then \
	  found=1; printf '[diagnose] NATIVE SQLITE :\n'; \
	  "$(DIAGNOSE_BIN)" --tenants-file "$(CFG_NATIVE_SQLITE)/native/tenants.json" || true; \
	fi; \
	if [ -d "$(CFG_DOCKER_SQLITE)" ]; then \
	  found=1; printf '[diagnose] DOCKER SQLITE :\n'; \
	  "$(DIAGNOSE_BIN)" --config-dir "$(CFG_DOCKER_SQLITE)" || true; \
	fi; \
	if [ -d "$(CFG_PODMAN_SQLITE)" ]; then \
	  found=1; printf '[diagnose] PODMAN SQLITE :\n'; \
	  "$(DIAGNOSE_BIN)" --config-dir "$(CFG_PODMAN_SQLITE)" || true; \
	fi; \
	if [ "$$found" -eq 0 ]; then \
	  printf '[diagnose] Aucun environnement initialisé sous %s — lancez d’abord `make native-local-sqlite` ou `make docker-local-sqlite`.\n' "$(AIGUARD_CONFIG)"; \
	fi

status:
	@set -eu; \
	printf '=== État des environnements ai-guard (%s) ===\n' "$(HOST_LABEL)"; \
	for svc in gateway dashboard; do \
	  pidf="$(CFG_NATIVE_SQLITE)/run/$$svc.pid"; \
	  if [ -f "$$pidf" ] && kill -0 "$$(cat "$$pidf")" 2>/dev/null; then \
	    printf '  [native] %s : ACTIF (PID %s)\n' "$$svc" "$$(cat "$$pidf")"; \
	  else \
	    printf '  [native] %s : arrêté\n' "$$svc"; \
	  fi; \
	done; \
	if command -v curl >/dev/null 2>&1; then \
	  printf '  [probe] gateway   127.0.0.1:%s/healthz -> %s\n' "$(GATEWAY_PORT)" "$$(curl -sf --max-time 2 "http://127.0.0.1:$(GATEWAY_PORT)/healthz" 2>/dev/null || echo 'indisponible')"; \
	  printf '  [probe] dashboard 127.0.0.1:%s/healthz -> %s\n' "$(DASHBOARD_PORT)" "$$(curl -sf --max-time 2 "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" 2>/dev/null || echo 'indisponible')"; \
	  printf '  [probe] local-ai  127.0.0.1:%s/health  -> %s\n' "$(LOCAL_AI_PORT)" "$$(curl -sf --max-time 2 "http://127.0.0.1:$(LOCAL_AI_PORT)/health" 2>/dev/null || echo 'indisponible')"; \
	fi; \
	if command -v docker >/dev/null 2>&1; then \
	  printf '\n--- Conteneurs Docker (projets ai-guard) ---\n'; \
	  docker ps --filter "label=com.docker.compose.project" --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' | grep -E 'NAMES|agentsandbox|ai-guard|mysql' || true; \
	fi; \
	if [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then \
	  printf '\n--- Conteneurs Podman ---\n'; \
	  "$(PODMAN_BIN)" ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null || true; \
	fi

verify-audit: build-cli
	@set -eu; \
	cred=""; \
	if [ -f "$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_DOCKER_SQLITE)/native-local/credential" ]; then \
	  cred="$(CFG_DOCKER_SQLITE)/native-local/credential"; \
	elif [ -f "$(CFG_PODMAN_SQLITE)/native-local/credential" ]; then \
	  cred="$(CFG_PODMAN_SQLITE)/native-local/credential"; \
	fi; \
	if [ -z "$$cred" ]; then \
	  printf '[ERREUR] Aucun credential opérateur trouvé sous %s — lancez d’abord un environnement.\n' "$(AIGUARD_CONFIG)" >&2; \
	  exit 1; \
	fi; \
	printf '[audit] Vérification de la chaîne d’audit via http://127.0.0.1:%s...\n' "$(GATEWAY_PORT)"; \
	"$(AIGUARD_BIN)" verify-audit --gateway "http://127.0.0.1:$(GATEWAY_PORT)" --credential-file "$$cred"

test-quick: check-prereqs
	@set -eu; \
	printf '[test] 1/3 cargo fmt --check...\n'; \
	cargo fmt --all -- --check; \
	printf '[test] 2/3 Frontend tsc + 473 tests...\n'; \
	if [ ! -d front/node_modules ]; then (cd front && npm ci); fi; \
	(cd front && ./node_modules/.bin/tsc --noEmit && npm test); \
	printf '[test] 3/3 release_workflow_guard...\n'; \
	cargo test --locked --offline --test release_workflow_guard

# ---------------------------------------------------------------------------
# 12. Arrêts propres (conservent toujours volumes & bases d'audit)
# ---------------------------------------------------------------------------
down-native-local-sqlite:
	@set -eu; \
	for svc in dashboard gateway; do \
	  pidf="$(CFG_NATIVE_SQLITE)/run/$$svc.pid"; \
	  if [ -f "$$pidf" ]; then \
	    pid=$$(cat "$$pidf"); \
	    if kill -0 "$$pid" 2>/dev/null; then \
	      kill "$$pid" 2>/dev/null || true; \
	      printf '[down] %s natif arrêté (PID %s)\n' "$$svc" "$$pid"; \
	    fi; \
	    rm -f "$$pidf"; \
	  fi; \
	done; \
	printf '[down] Base SQLite conservée dans %s/native\n' "$(CFG_NATIVE_SQLITE)"

down-docker-local-sqlite:
	@set -eu; \
	if [ -x "$(AIGUARD_BIN)" ] && [ -d "$(CFG_DOCKER_SQLITE)" ]; then \
	  "$(AIGUARD_BIN)" down --runtime docker --source . --config-dir "$(CFG_DOCKER_SQLITE)" --stack-name "$(STACK_DOCKER_SQLITE)"; \
	else \
	  docker compose -p "$(STACK_DOCKER_SQLITE)" -f deploy/docker/compose.yaml stop 2>/dev/null || true; \
	fi; \
	printf '[down] Pile Docker %s arrêtée (volume audit_data conservé).\n' "$(STACK_DOCKER_SQLITE)"

down-podman-local-sqlite:
	@set -eu; \
	if [ -x "$(AIGUARD_BIN)" ] && [ -d "$(CFG_PODMAN_SQLITE)" ]; then \
	  "$(AIGUARD_BIN)" down --runtime podman --source . $(PODMAN_PROGRAM_FLAG) --config-dir "$(CFG_PODMAN_SQLITE)" --stack-name "$(STACK_PODMAN_SQLITE)"; \
	elif [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then \
	  "$(PODMAN_BIN)" compose -p "$(STACK_PODMAN_SQLITE)" -f deploy/podman/compose.yaml stop 2>/dev/null || true; \
	fi; \
	printf '[down] Pile Podman %s arrêtée (volume audit_data conservé).\n' "$(STACK_PODMAN_SQLITE)"

down-docker-local-qwen:
	@set -eu; \
	docker compose --env-file .env.exemple.local-qwen -p "$(STACK_LOCAL_AI)" -f deploy/local-ai/compose.yaml stop 2>/dev/null || true; \
	printf '[down] IA locale %s arrêtée.\n' "$(STACK_LOCAL_AI)"

down-docker-local-sso:
	@set -eu; \
	envf="$(CFG_DOCKER_SSO)/sso.env"; \
	if [ -f "$$envf" ]; then \
	  AI_GUARD_SSO_IDENTITY_NETWORK=placeholder docker compose --env-file "$$envf" -p "$(STACK_DOCKER_SSO)" -f deploy/docker/compose.sso.yaml stop ingress dashboard gateway 2>/dev/null || true; \
	  docker compose --env-file "$$envf" -p "$(STACK_DOCKER_IDP)" -f deploy/keycloak-demo/compose.yaml --profile keycloak-demo-http stop 2>/dev/null || true; \
	fi; \
	printf '[down] Pile Docker SSO (%s / %s) arrêtée (volumes conservés).\n' "$(STACK_DOCKER_SSO)" "$(STACK_DOCKER_IDP)"

down-podman-local-sso:
	@set -eu; \
	envf="$(CFG_PODMAN_SSO)/sso.env"; \
	if [ -f "$$envf" ] && [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then \
	  AI_GUARD_SSO_IDENTITY_NETWORK=placeholder "$(PODMAN_BIN)" compose --env-file "$$envf" -p "$(STACK_PODMAN_SSO)" -f deploy/podman/compose.sso.yaml stop ingress dashboard gateway 2>/dev/null || true; \
	  "$(PODMAN_BIN)" compose --env-file "$$envf" -p "$(STACK_PODMAN_IDP)" -f deploy/keycloak-demo/compose.yaml --profile keycloak-demo-http stop 2>/dev/null || true; \
	fi; \
	printf '[down] Pile Podman SSO (%s / %s) arrêtée (volumes conservés).\n' "$(STACK_PODMAN_SSO)" "$(STACK_PODMAN_IDP)"

down-docker-local-mysql:
	@set -eu; \
	if [ -d "$(CFG_MYSQL)" ]; then \
	  QA_MYSQL_PRIVATE_DIR="$(CFG_MYSQL)" QA_MYSQL_PROJECT="$(STACK_MYSQL)" QA_MYSQL_PORT="$(MYSQL_PORT)" QA_MYSQL_IMAGE_DIGEST="0000000000000000000000000000000000000000000000000000000000000000" \
	    docker compose -p "$(STACK_MYSQL)" -f tests/e2e/mysql/compose.yaml --profile mysql-password --profile mysql-mtls stop 2>/dev/null || true; \
	fi; \
	printf '[down] MySQL 8.4 QA (%s) arrêté.\n' "$(STACK_MYSQL)"

down-all: down-native-local-sqlite down-docker-local-sqlite down-podman-local-sqlite down-docker-local-qwen down-docker-local-sso down-podman-local-sso down-docker-local-mysql
	@printf '[down] Tous les environnements Makefile ont été arrêtés proprement.\n'
