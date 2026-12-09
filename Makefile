# ai-guard — Makefile de démarrage rapide, prérequis, build et environnements de test
# Compatible macOS (Apple Silicon / Intel) et Linux (x86_64 / ARM64)
#
# Usage rapide après `git pull` :
#   make help                           # Afficher toutes les cibles, options et plateforme détectée
#   make native-local-sqlite            # Hôte natif SQLite (Mode 1, sans conteneur, le plus rapide)
#   make native-local-guardport         # Mode 3 Unleash GuardPort v1/v1.1 + TLS 1.3 / mTLS natif Rust
#   make native-local-aifm              # Mode 2 AIFM-023 (/api/v1/installations/*) + UI 2026
#   make broker-docker-local            # Broker owned_execution + providers_file + egress P1/G05 (Docker, ALLOW_ROOTFUL=1 sur macOS)
#   make broker-podman-local            # Broker owned_execution + providers_file + egress P1/G05 (Podman rootless)
#   make broker-allow-session-egress    # Approuver la politique E1 d'egress d'une session (SESSION_ID=... ALLOW=...)
#   make docker-local-sqlite            # Full local Docker + SQLite (ALLOW_ROOTFUL=1 sur Docker Desktop)
#   make podman-local-sqlite            # Full local Podman rootless + SQLite (auto-socket macOS / natif Linux)
#   make docker-local-sqlite-rules      # Docker + SQLite + juge déterministe rust-rules
#   make podman-local-sqlite-rules      # Podman + SQLite + juge déterministe rust-rules
#   make docker-local-sqlite-jev        # Docker + SQLite + Jev TypeSafe réel (JEV_KEY_FILE=...)
#   make podman-local-sqlite-jev        # Podman + SQLite + Jev TypeSafe réel (JEV_KEY_FILE=...)
#   make docker-local-qwen              # IA locale conteneurisée Qwen2.5-0.5B sous Docker (<= 1 Go RAM)
#   make podman-local-qwen              # IA locale conteneurisée Qwen2.5-0.5B sous Podman (<= 1 Go RAM)
#   make docker-local-sso               # Découverte SSO OIDC Keycloak local sous Docker (DEMO loopback)
#   make podman-local-sso               # Découverte SSO OIDC Keycloak local sous Podman (DEMO loopback)
#   make docker-local-mysql-tls         # MySQL 8.4 Docker durci TLSv1.3 (mot de passe + REQUIRE SSL)
#   make docker-local-mysql-mtls        # MySQL 8.4 Docker durci mTLS X.509 (REQUIRE X509)
#   make podman-local-mysql-tls         # MySQL 8.4 Podman durci TLSv1.3 (mot de passe + REQUIRE SSL)
#   make podman-local-mysql-mtls        # MySQL 8.4 Podman durci mTLS X.509 (REQUIRE X509)
#   make k8s-preflight                  # Prévol Kubernetes lecture seule + rendu Kustomize hors ligne
#   make k8s-local-inspect              # Provisionner l'identité K8s d'inspection + kubernetes doctor
#   make k8s-local-up                   # Recette K8s multi-tenant complète (CSI + RWOP + tenant A/B + doctor)
#   make k8s-local-doctor               # Rejouer kubernetes doctor --check-permissions (jetons renouvelés)
#   make k8s-local-test-netpol          # Test CNI NetworkPolicy réel sur le cluster (docker_desktop_tcp_network_policy)
#
# Invariant architecture : ce Makefile n'embarque aucune logique métier ; il délègue
# systématiquement aux binaires Rust (agentsandbox, ai-guard-diagnose), kubectl et Compose.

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
GUARDPORT_PORT         ?= 8443
GUARDPORT_TLS          ?= 1
LOCAL_AI_PORT          ?= 18090
MYSQL_PORT             ?= 13306
SSO_IDP_HOST           ?= keycloak.ai-guard.test
SSO_IDP_PORT           ?= 18080
K8S_CONTEXT            ?= docker-desktop
K8S_ENABLE_PREFLIGHT_CREATE ?= 0
AIFM_TENANT_ID         ?= 00000001-0000-4000-8000-000000000001
AIFM_INSTALLATION_ID   ?= 00000002-0000-4000-8000-000000000001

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
STACK_PODMAN_LOCAL_AI  ?= ai-guard-local-ai-podman
STACK_MYSQL            ?= ai-guard-mysql-make
STACK_PODMAN_MYSQL     ?= ai-guard-mysql-podman-make

# Tags d'images locales
CONTROL_IMAGE          ?= agentsandbox-control:local
SSO_CONTROL_IMAGE      ?= agentsandbox-control:local-sso
SSO_IDP_IMAGE          ?= ai-guard-keycloak-demo:local-sso

# Options Jev TypeSafe (pour docker-local-sqlite-jev / podman-local-sqlite-jev)
JEV_URL                ?= https://api.typesafe.ai/v1/systemone
JEV_MODEL              ?= jev-latest
JEV_KEY_FILE           ?=

# Option MySQL 8.4 (digest manifeste SHA-256 64 hex de l'image locale mysql@sha256:...)
MYSQL_IMAGE_DIGEST     ?=

# Versions optionnelles des clients IA embarqués dans l'image worker (ex: CODEX_VERSION=0.174.0 CLAUDE_CODE_VERSION=2.1.337)
CODEX_VERSION          ?=
CLAUDE_CODE_VERSION    ?=
PROVIDER_BUILD_FLAGS   := $(if $(strip $(CODEX_VERSION)),--codex-version "$(CODEX_VERSION)") $(if $(strip $(CLAUDE_CODE_VERSION)),--claude-code-version "$(CLAUDE_CODE_VERSION)")
FORCE_REBUILD          ?= 0
SKIP_IMAGE_BUILD       ?= 0

# Options Broker local owned_execution + managed_clients + egress médié P1/G05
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

.PHONY: help check-prereqs check-docker check-podman check-k8s \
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
	diagnose status verify-audit test-quick \
	down-native-local-sqlite down-native-local-guardport down-native-local-aifm \
	down-broker-docker-local down-broker-podman-local \
	down-docker-local-sqlite down-podman-local-sqlite \
	down-docker-local-qwen down-podman-local-qwen \
	down-docker-local-sso down-podman-local-sso \
	down-docker-local-mysql down-podman-local-mysql \
	down-k8s-local down-all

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
	@printf '  make check-k8s                  Vérifier kubectl, contexte K8S_CONTEXT, nœuds, CNI et CSI\n'
	@printf '  make build-cli                  Compiler les binaires Rust (PROFILE=%s)\n' "$(PROFILE)"
	@printf '  make build-front                Compiler le frontend TypeScript 2026 (front/dist/)\n'
	@printf '  make build-images-docker        Construire les images Docker locales (agentsandbox-control:local)\n'
	@printf '  make build-images-podman        Construire les images Podman locales\n\n'
	@printf 'HÔTE NATIF (Mode 1 Standalone, Mode 2 AIFM-023, Mode 3 Unleash GuardPort) :\n'
	@printf '  make native-local-sqlite        Mode 1 : SQLite Store15 + UI 2026 + rust-rules (sans conteneur)\n'
	@printf '  make native-local-guardport     Mode 3 : Unleash GuardPort v1/v1.1 + TLS 1.3 / mTLS (port %s)\n' "$(GUARDPORT_PORT)"
	@printf '  make native-local-aifm          Mode 2 : AIFM-023 (/api/v1/installations/*) + UI 2026\n\n'
	@printf 'BROKER LOCAL OWNED + PROVIDERS + EGRESS MÉDIÉ P1/G05 (network=none + broker_proxy_v1) :\n'
	@printf '  make broker-docker-local        Gateway + UI + broker serve owned (Docker, Codex + Claude API)\n'
	@printf '  make broker-podman-local        Gateway + UI + broker serve owned (Podman rootless, Codex + Claude API)\n'
	@printf '  make broker-allow-session-egress Approuver l’egress E1 d’une session (SESSION_ID=... ALLOW=...)\n\n'
	@printf 'DOCKER (SQLite, Juges, IA locale, SSO, MySQL 8.4) :\n'
	@printf '  make docker-local-sqlite        Full local Docker + SQLite Store15 (mode nominal V1)\n'
	@printf '  make docker-local-sqlite-rules  Docker + SQLite + juge déterministe rust-rules (0 clé API)\n'
	@printf '  make docker-local-sqlite-jev    Docker + SQLite + Jev TypeSafe réel (exige JEV_KEY_FILE=...)\n'
	@printf '  make docker-local-qwen          IA locale conteneurisée Qwen2.5-0.5B (<= 1 Go RAM, port %s)\n' "$(LOCAL_AI_PORT)"
	@printf '  make docker-local-sso           Découverte SSO OIDC Keycloak DEMO sous Docker (loopback)\n'
	@printf '  make docker-local-mysql-tls     MySQL 8.4 Docker durci TLSv1.3 (REQUIRE SSL, port %s)\n' "$(MYSQL_PORT)"
	@printf '  make docker-local-mysql-mtls    MySQL 8.4 Docker durci mTLS X.509 (REQUIRE X509, port %s)\n\n' "$(MYSQL_PORT)"
	@printf 'PODMAN ROOTLESS (parité complète avec Docker — macOS Podman Desktop & Linux) :\n'
	@printf '  make podman-local-sqlite        Full local Podman rootless + SQLite Store15\n'
	@printf '  make podman-local-sqlite-rules  Podman + SQLite + juge déterministe rust-rules (0 clé API)\n'
	@printf '  make podman-local-sqlite-jev    Podman + SQLite + Jev TypeSafe réel (exige JEV_KEY_FILE=...)\n'
	@printf '  make podman-local-qwen          IA locale conteneurisée Qwen2.5-0.5B sous Podman (port %s)\n' "$(LOCAL_AI_PORT)"
	@printf '  make podman-local-sso           Découverte SSO OIDC Keycloak DEMO sous Podman (loopback)\n'
	@printf '  make podman-local-mysql-tls     MySQL 8.4 Podman durci TLSv1.3 (REQUIRE SSL, port %s)\n' "$(MYSQL_PORT)"
	@printf '  make podman-local-mysql-mtls    MySQL 8.4 Podman durci mTLS X.509 (REQUIRE X509, port %s)\n\n' "$(MYSQL_PORT)"
	@printf 'KUBERNETES (macOS docker-desktop / Linux kind|minikube|k3s — K8S_CONTEXT=%s) :\n' "$(K8S_CONTEXT)"
	@printf '  make k8s-preflight              Prévol lecture seule + rendu Kustomize hors ligne (0 mutation)\n'
	@printf '  make k8s-local-inspect          Provisionner ai-guard-preflight + CA/jeton 10m + kubernetes doctor\n'
	@printf '  make k8s-local-up               Recette multi-tenant complète (CSI + RWOP + control + tenant A/B + doctor)\n'
	@printf '  make k8s-local-doctor           Renouveler les jetons éphémères et relancer kubernetes doctor\n'
	@printf '  make k8s-local-test-netpol      Test CNI NetworkPolicy réel (docker_desktop_tcp_network_policy)\n\n'
	@printf 'EXPLOITATION, DIAGNOSTIC & ARRÊT PROPRE (volumes & audits conservés) :\n'
	@printf '  make status                     État natif, GuardPort, AIFM, Docker, Podman & Kubernetes\n'
	@printf '  make diagnose                   Diagnostic hors ligne en lecture seule (ai-guard-diagnose)\n'
	@printf '  make verify-audit               Vérifier la chaîne cryptographique SQLite native\n'
	@printf '  make test-quick                 Vérif rapide (cargo fmt, front tsc + 473 tests, release guard)\n'
	@printf '  make down-native-local-sqlite   Arrêter gateway + dashboard natifs (Mode 1)\n'
	@printf '  make down-native-local-guardport Arrêter la façade GuardPort v1/v1.1 (Mode 3)\n'
	@printf '  make down-native-local-aifm     Arrêter le gateway AIFM-023 + dashboard (Mode 2)\n'
	@printf '  make down-broker-docker-local   Arrêter broker owned + gateway + dashboard (Docker)\n'
	@printf '  make down-broker-podman-local   Arrêter broker owned + gateway + dashboard (Podman)\n'
	@printf '  make down-docker-local-sqlite   Arrêter la pile Docker SQLite\n'
	@printf '  make down-podman-local-sqlite   Arrêter la pile Podman SQLite\n'
	@printf '  make down-docker-local-qwen     Arrêter Qwen Docker\n'
	@printf '  make down-podman-local-qwen     Arrêter Qwen Podman\n'
	@printf '  make down-docker-local-sso      Arrêter Docker SSO + Keycloak DEMO\n'
	@printf '  make down-podman-local-sso      Arrêter Podman SSO + Keycloak DEMO\n'
	@printf '  make down-docker-local-mysql    Arrêter MySQL 8.4 Docker\n'
	@printf '  make down-podman-local-mysql    Arrêter MySQL 8.4 Podman\n'
	@printf '  make down-k8s-local             Désinstaller proprement les objets K8s locaux (ordre inverse sûr)\n'
	@printf '  make down-all                   Arrêter tous les environnements locaux (hors cluster K8s)\n\n'
	@printf 'OPTIONS UTILES (variables surchargeables) :\n'
	@printf '  ALLOW_ROOTFUL=1                 Requis sur Docker Desktop (macOS) ou Docker rootful (Linux)\n'
	@printf '  PROFILE=debug|release           Profil Cargo (défaut: release ; debug plus rapide en dev)\n'
	@printf '  AIGUARD_CONFIG=/chemin/prive    Dossier privé 0700 hors dépôt (défaut: %s)\n' "$(AIGUARD_CONFIG)"
	@printf '  GATEWAY_PORT=8787 DASHBOARD_PORT=4000 GUARDPORT_PORT=8443 GUARDPORT_TLS=1|0\n'
	@printf '  TENANT_ID=%s  OPERATOR_NAME="%s"  OPERATOR_ORG="%s"\n' "$(TENANT_ID)" "$(OPERATOR_NAME)" "$(OPERATOR_ORG)"
	@printf '  PODMAN_ENDPOINT=unix://...      Socket Podman explicite (auto sur macOS, natif sur Linux)\n'
	@printf '  K8S_CONTEXT=docker-desktop      Contexte kubectl ciblé (ex: kind-dev ou minikube sur Linux)\n'
	@printf '  K8S_ENABLE_PREFLIGHT_CREATE=1   Ajoute le Role create pods (local-preflight.json) à k8s-local-inspect\n'
	@printf '  OPENSSL_BIN=/chemin/openssl     Binaire OpenSSL 3+ (auto-détecté Homebrew sur macOS, natif Linux)\n'
	@printf '  JEV_KEY_FILE=/chemin/0600       Fichier clé Bearer TypeSafe (pour *-local-sqlite-jev)\n'
	@printf '  MYSQL_IMAGE_DIGEST=<64hex>      Digest SHA-256 local mysql@sha256:... (auto-détecté si mysql:8.4 présent)\n\n'
	@printf 'EXEMPLES :\n'
	@printf '  make native-local-sqlite PROFILE=debug\n'
	@printf '  make native-local-guardport PROFILE=debug             # Mode 3 Unleash GuardPort v1/v1.1 + mTLS\n'
	@printf '  make native-local-aifm PROFILE=debug                  # Mode 2 AIFM-023 + UI 2026\n'
	@printf '  make docker-local-sqlite ALLOW_ROOTFUL=1              # macOS Docker Desktop / Linux rootful\n'
	@printf '  make podman-local-sqlite                              # Podman Desktop rootless / Linux Podman\n'
	@printf '  make podman-local-mysql-mtls                          # MySQL 8.4 Podman mTLS X.509\n'
	@printf '  make k8s-local-inspect PROFILE=debug                  # Inspection K8s + agentsandbox kubernetes doctor\n'
	@printf '  make k8s-local-up PROFILE=debug                       # Recette K8s multi-tenant complète (CSI+RWOP+A/B)\n'
	@printf '  make k8s-local-test-netpol                            # Test CNI NetworkPolicy réel\n\n'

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

check-k8s:
	@set -eu; \
	command -v kubectl >/dev/null 2>&1 || { printf '[ERREUR] kubectl introuvable dans le PATH.\n' >&2; exit 1; }; \
	ctx=$$(kubectl config current-context 2>/dev/null || true); \
	printf '[prereqs] Contexte kubectl courant : %s (attendu : %s)\n' "$${ctx:-<aucun>}" "$(K8S_CONTEXT)"; \
	if [ "$$ctx" != "$(K8S_CONTEXT)" ]; then \
	  printf '[ERREUR] Contexte courant différent de "%s" — arrêt préventif sans toucher le cluster.\n' "$(K8S_CONTEXT)" >&2; \
	  printf '         Passez K8S_CONTEXT=<contexte> explicitement ou basculez via `kubectl config use-context %s`.\n' "$(K8S_CONTEXT)" >&2; \
	  exit 1; \
	fi; \
	kubectl --context "$(K8S_CONTEXT)" --request-timeout=10s version >/dev/null || { \
	  printf '[ERREUR] API Kubernetes injoignable sur le contexte "%s".\n' "$(K8S_CONTEXT)" >&2; \
	  exit 1; \
	}; \
	printf '[prereqs] Cluster Kubernetes joignable (%s).\n' "$(K8S_CONTEXT)"

build-images-docker: check-docker
	@set -eu; \
	if [ "$(SKIP_IMAGE_BUILD)" = "1" ]; then \
	  docker image inspect "$(CONTROL_IMAGE)" >/dev/null 2>&1 || { printf '[ERREUR] SKIP_IMAGE_BUILD=1 mais image %s absente sous Docker.\n' "$(CONTROL_IMAGE)" >&2; exit 1; }; \
	  docker image inspect agentsandbox-worker:local >/dev/null 2>&1 || { printf '[ERREUR] SKIP_IMAGE_BUILD=1 mais image agentsandbox-worker:local absente sous Docker.\n' >&2; exit 1; }; \
	  printf '[build] Images Docker préchargées vérifiées (%s, agentsandbox-worker:local ; SKIP_IMAGE_BUILD=1).\n' "$(CONTROL_IMAGE)"; \
	else \
	  printf '[build] Construction des images locales Docker (agentsandbox build)...\n'; \
	  "$(AIGUARD_BIN)" build --runtime docker --source . $(PROVIDER_BUILD_FLAGS) $(ROOTFUL_FLAG); \
	fi

build-images-podman: check-podman
	@set -eu; \
	if [ "$(SKIP_IMAGE_BUILD)" = "1" ]; then \
	  "$(PODMAN_BIN)" image inspect "$(CONTROL_IMAGE)" >/dev/null 2>&1 || { printf '[ERREUR] SKIP_IMAGE_BUILD=1 mais image %s absente sous Podman.\n' "$(CONTROL_IMAGE)" >&2; exit 1; }; \
	  "$(PODMAN_BIN)" image inspect agentsandbox-worker:local >/dev/null 2>&1 || { printf '[ERREUR] SKIP_IMAGE_BUILD=1 mais image agentsandbox-worker:local absente sous Podman.\n' >&2; exit 1; }; \
	  printf '[build] Images Podman préchargées vérifiées (%s, agentsandbox-worker:local ; SKIP_IMAGE_BUILD=1).\n' "$(CONTROL_IMAGE)"; \
	else \
	  printf '[build] Construction des images locales Podman (agentsandbox build)...\n'; \
	  "$(AIGUARD_BIN)" build --runtime podman --source . $(PODMAN_PROGRAM_FLAG) $(PROVIDER_BUILD_FLAGS) $(ROOTFUL_FLAG) || { \
	    printf '[ERREUR] Échec du build Podman. Sur macOS Podman Machine sans swap, la compilation release Rust requiert >= 10 GiB RAM dans la VM (ou importez les images OCI CI/Docker via `docker save ... | podman load` puis relancez avec SKIP_IMAGE_BUILD=1).\n' >&2; \
	    exit 1; \
	  }; \
	fi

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
# 2b. Mode 3 — Unleash GuardPort v1 / v1.1 (TLS 1.3 + mTLS natif Rust par défaut)
# ---------------------------------------------------------------------------
native-local-guardport: build-cli build-front
	@set -eu; \
	ossl="$(OPENSSL_BIN)"; \
	if [ "$(GUARDPORT_TLS)" = "1" ]; then \
	  if [ -z "$$ossl" ] || [ ! -x "$$ossl" ]; then \
	    printf '[ERREUR] OpenSSL 3+ requis pour générer la PKI mTLS GuardPort (ou passez GUARDPORT_TLS=0).\n' >&2; exit 1; \
	  fi; \
	  case "$$("$$ossl" version 2>/dev/null || true)" in "OpenSSL 3."*|"OpenSSL 4."*) ;; *) \
	    printf '[ERREUR] OpenSSL 3+ requis (détecté : %s). Installez openssl@3 ou passez GUARDPORT_TLS=0.\n' "$$("$$ossl" version 2>/dev/null || true)" >&2; exit 1 ;; \
	  esac; \
	fi; \
	umask 077; \
	gp="$(CFG_NATIVE_GUARDPORT)"; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$$gp" "$$gp/run" "$$gp/secrets" "$$gp/pki"; \
	if [ ! -f "$$gp/native/closure/manifest.json" ]; then \
	  printf '[init] Initialisation Store15 SQLite pour GuardPort dans %s/native...\n' "$$gp"; \
	  "$(AIGUARD_BIN)" human-sources initialize-native \
	    --output-dir "$$gp/native" \
	    --tenant-id "$(TENANT_ID)" \
	    --initial-operator-name "$(OPERATOR_NAME)" \
	    --initial-operator-organization "$(OPERATOR_ORG)" \
	    --initial-operator-capabilities "read-metadata,read-content,export,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,approve-launch,read-memberships,read-configuration,launch-session,send-session-message,approve-egress,stop-session,settle-execution"; \
	fi; \
	if [ ! -f "$$gp/secrets/hmac.key" ]; then \
	  rand_hex() { if [ -n "$$ossl" ] && [ -x "$$ossl" ]; then "$$ossl" rand -hex "$$1" | tr -d '\r\n'; else od -An -tx1 -N "$$1" /dev/urandom | tr -d ' \t\r\n'; fi; }; \
	  printf '%s' "$$(rand_hex 32)" > "$$gp/secrets/hmac.key"; \
	  printf 'gp-runner-%s' "$$(rand_hex 24)" > "$$gp/secrets/runner.token"; \
	  printf 'gp-viewer-%s' "$$(rand_hex 24)" > "$$gp/secrets/viewer.token"; \
	  chmod 0600 "$$gp/secrets/hmac.key" "$$gp/secrets/runner.token" "$$gp/secrets/viewer.token"; \
	fi; \
	mtls_ids='[]'; \
	if [ "$(GUARDPORT_TLS)" = "1" ]; then \
	  mtls_ids='["unleash-local"]'; \
	  if [ ! -f "$$gp/pki/server.crt" ] || [ ! -f "$$gp/pki/client.crt" ]; then \
	    printf '[init] Génération PKI TLS 1.3 + mTLS privée dans %s/pki...\n' "$$gp"; \
	    printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$$gp/pki/req.cnf"; \
	    "$$ossl" req -config "$$gp/pki/req.cnf" -x509 -newkey rsa:2048 -sha256 -days 7 -noenc \
	      -subj "/CN=ai-guard-guardport-ca" -keyout "$$gp/pki/ca.key" -out "$$gp/pki/ca.crt" \
	      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1; \
	    "$$ossl" req -config "$$gp/pki/req.cnf" -new -newkey rsa:2048 -sha256 -noenc \
	      -subj "/CN=localhost" -keyout "$$gp/pki/server.key" -out "$$gp/pki/server.csr" >/dev/null 2>&1; \
	    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$$gp/pki/server.ext"; \
	    "$$ossl" x509 -req -in "$$gp/pki/server.csr" -CA "$$gp/pki/ca.crt" -CAkey "$$gp/pki/ca.key" -CAcreateserial -days 7 -sha256 \
	      -extfile "$$gp/pki/server.ext" -out "$$gp/pki/server.crt" >/dev/null 2>&1; \
	    "$$ossl" req -config "$$gp/pki/req.cnf" -new -newkey rsa:2048 -sha256 -noenc \
	      -subj "/CN=unleash-local" -keyout "$$gp/pki/client.key" -out "$$gp/pki/client.csr" >/dev/null 2>&1; \
	    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:unleash-local\n' > "$$gp/pki/client.ext"; \
	    "$$ossl" x509 -req -in "$$gp/pki/client.csr" -CA "$$gp/pki/ca.crt" -CAkey "$$gp/pki/ca.key" -CAcreateserial -days 7 -sha256 \
	      -extfile "$$gp/pki/client.ext" -out "$$gp/pki/client.crt" >/dev/null 2>&1; \
	    chmod 0600 "$$gp/pki/"*; \
	  fi; \
	fi; \
	printf '{\n  "path_prefix": null,\n  "default_tenant": {\n    "rules": {\n      "policy_revision": 1,\n      "profile": "strict",\n      "allowed_workspace_roots": ["/workspace"],\n      "allowed_connectors": ["linear"],\n      "denied_connectors": [],\n      "allowed_egress_hosts": ["api.github.com"],\n      "denied_egress_hosts": [],\n      "allowed_model_providers": ["ollama"],\n      "model_local_only": false,\n      "default_allow_ttl_ms": 60000,\n      "default_approval_ttl_ms": 300000,\n      "default_server_budget_ms": 1800,\n      "jev_max_timeout_ms": 4500,\n      "jev_fail_mode": "unavailable",\n      "max_requests_per_second": 200,\n      "external_admin_url": null\n    }\n  },\n  "tenants": {\n    "%s": {\n      "hmac_key_file": "%s/secrets/hmac.key",\n      "runner_token_file": "%s/secrets/runner.token",\n      "viewer_token_file": "%s/secrets/viewer.token",\n      "mtls_allowed_identities": %s,\n      "rules": {\n        "policy_revision": 1,\n        "profile": "strict",\n        "allowed_workspace_roots": ["/workspace"],\n        "allowed_connectors": ["linear"],\n        "allowed_egress_hosts": ["api.github.com"],\n        "allowed_model_providers": ["ollama"]\n      }\n    }\n  }\n}\n' "$(TENANT_ID)" "$$gp" "$$gp" "$$gp" "$$mtls_ids" > "$$gp/guard-v1.json"; \
	chmod 0600 "$$gp/guard-v1.json"; \
	for svc in gateway dashboard; do \
	  pidf="$$gp/run/$$svc.pid"; \
	  if [ -f "$$pidf" ] && kill -0 "$$(cat "$$pidf")" 2>/dev/null; then \
	    kill "$$(cat "$$pidf")" 2>/dev/null || true; sleep 1; \
	  fi; \
	done; \
	if [ "$(GUARDPORT_TLS)" = "1" ]; then \
	  printf '[up] Démarrage gateway Mode 3 GuardPort v1/v1.1 + mTLS sur https://127.0.0.1:%s...\n' "$(GUARDPORT_PORT)"; \
	  nohup "$(AIGUARD_BIN)" gateway \
	    --listen "127.0.0.1:$(GUARDPORT_PORT)" \
	    --tenants-file "$$gp/native/tenants.json" \
	    --human-sources-manifest "$$gp/native/closure/manifest.json" \
	    --human-control-config-revision 1 \
	    --policy "$(CURDIR)/policies/default.json" \
	    --jev-backend rust-rules \
	    --guard-v1-config "$$gp/guard-v1.json" \
	    --tls-cert "$$gp/pki/server.crt" \
	    --tls-key "$$gp/pki/server.key" \
	    --mtls-ca-cert "$$gp/pki/ca.crt" \
	    >"$$gp/run/gateway.log" 2>&1 </dev/null & echo $$! >"$$gp/run/gateway.pid"; \
	  i=0; until printf 'header = "Authorization: Bearer %s"\n' "$$(cat "$$gp/secrets/runner.token")" | curl -sf -K - \
	    --cacert "$$gp/pki/ca.crt" --cert "$$gp/pki/client.crt" --key "$$gp/pki/client.key" \
	    "https://127.0.0.1:$(GUARDPORT_PORT)/v1/health" >/dev/null 2>&1; do \
	    i=$$((i + 1)); [ "$$i" -lt 30 ] || { printf '[ERREUR] Échec GuardPort mTLS — consultez %s/run/gateway.log\n' "$$gp" >&2; exit 1; }; \
	    sleep 1; \
	  done; \
	  printf '\n================================================================================\n'; \
	  printf '  [OK] Environnement MODE 3 UNLEASH GUARDPORT v1/v1.1 (TLS 1.3 + mTLS) démarré\n'; \
	  printf '================================================================================\n'; \
	  printf '  1. Endpoint mTLS (loopback) : https://127.0.0.1:%s/v1/*\n' "$(GUARDPORT_PORT)"; \
	  printf '  2. Matériel privé (0600, jamais affiché ici) :\n'; \
	  printf '     - Config GuardPort : %s/guard-v1.json\n' "$$gp"; \
	  printf '     - Jeton runner     : %s/secrets/runner.token\n' "$$gp"; \
	  printf '     - Jeton viewer     : %s/secrets/viewer.token\n' "$$gp"; \
	  printf '     - Clé HMAC-SHA256  : %s/secrets/hmac.key\n' "$$gp"; \
	  printf '     - PKI mTLS         : %s/pki/{ca.crt,client.crt,client.key}\n' "$$gp"; \
	  printf '\n  3. Test rapide mTLS (v1 et v1.1, Bearer passé via stdin) :\n'; \
	  printf '     printf '\''header = "Authorization: Bearer %%s"\\n'\'' "$$(cat "%s/secrets/runner.token")" | curl -sS -K - \\\n' "$$gp"; \
	  printf '       --cacert "%s/pki/ca.crt" --cert "%s/pki/client.crt" --key "%s/pki/client.key" \\\n' "$$gp" "$$gp" "$$gp"; \
	  printf '       -H "x-unleash-guard-contract: unleash.guard.v1.1" \\\n'; \
	  printf '       https://127.0.0.1:%s/v1/health\n' "$(GUARDPORT_PORT)"; \
	  printf '\n  4. Arrêt propre : make down-native-local-guardport\n'; \
	  printf '================================================================================\n\n'; \
	else \
	  printf '[up] Démarrage gateway Mode 3 GuardPort HTTP (127.0.0.1:%s) + dashboard UI 2026 (127.0.0.1:%s)...\n' "$(GATEWAY_PORT)" "$(DASHBOARD_PORT)"; \
	  nohup "$(AIGUARD_BIN)" gateway \
	    --listen "127.0.0.1:$(GATEWAY_PORT)" \
	    --tenants-file "$$gp/native/tenants.json" \
	    --human-sources-manifest "$$gp/native/closure/manifest.json" \
	    --human-control-config-revision 1 \
	    --policy "$(CURDIR)/policies/default.json" \
	    --jev-backend rust-rules \
	    --guard-v1-config "$$gp/guard-v1.json" \
	    >"$$gp/run/gateway.log" 2>&1 </dev/null & echo $$! >"$$gp/run/gateway.pid"; \
	  nohup "$(AIGUARD_BIN)" dashboard \
	    --listen "127.0.0.1:$(DASHBOARD_PORT)" \
	    --upstream "http://127.0.0.1:$(GATEWAY_PORT)" \
	    --human-source-mode owned_sources --shared-tenants --front-dir "$(CURDIR)/front/dist" \
	    >"$$gp/run/dashboard.log" 2>&1 </dev/null & echo $$! >"$$gp/run/dashboard.pid"; \
	  i=0; until "$(AIGUARD_BIN)" healthcheck --url "http://127.0.0.1:$(GATEWAY_PORT)/healthz" --url "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" >/dev/null 2>&1; do \
	    i=$$((i + 1)); [ "$$i" -lt 30 ] || { printf '[ERREUR] Échec GuardPort HTTP — consultez %s/run/*.log\n' "$$gp" >&2; exit 1; }; \
	    sleep 1; \
	  done; \
	  printf '\n================================================================================\n'; \
	  printf '  [OK] Environnement MODE 3 GUARDPORT v1/v1.1 (HTTP loopback) + UI 2026 démarré\n'; \
	  printf '================================================================================\n'; \
	  printf '  - GuardPort API   : http://127.0.0.1:%s/v1/* (runner: %s/secrets/runner.token)\n' "$(GATEWAY_PORT)" "$$gp"; \
	  printf '  - Dashboard 2026  : http://127.0.0.1:%s (opérateur: %s/native/closure/initial-operator/credential)\n' "$(DASHBOARD_PORT)" "$$gp"; \
	  printf '  - Arrêt propre    : make down-native-local-guardport\n'; \
	  printf '================================================================================\n\n'; \
	fi

# ---------------------------------------------------------------------------
# 2c. Mode 2 — AIFM-023 (/api/v1/installations/{id}/*) + base compagnon isolée + UI 2026
# ---------------------------------------------------------------------------
native-local-aifm: build-cli build-front
	@set -eu; \
	umask 077; \
	af="$(CFG_NATIVE_AIFM)"; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$$af" "$$af/run" "$$af/secrets" "$$af/state" "$$af/k8s"; \
	if [ ! -f "$$af/native/closure/manifest.json" ]; then \
	  printf '[init] Initialisation Store15 SQLite + UI 2026 pour AIFM dans %s/native...\n' "$$af"; \
	  "$(AIGUARD_BIN)" human-sources initialize-native \
	    --output-dir "$$af/native" \
	    --tenant-id "$(TENANT_ID)" \
	    --initial-operator-name "$(OPERATOR_NAME)" \
	    --initial-operator-organization "$(OPERATOR_ORG)" \
	    --initial-operator-capabilities "read-metadata,read-content,export,read-tenant-metadata,manage-memberships,manage-grants,read-broker-registry,read-worker-registry,approve-launch,read-memberships,read-configuration,launch-session,send-session-message,approve-egress,stop-session,settle-execution"; \
	fi; \
	ossl="$(OPENSSL_BIN)"; \
	rand_hex() { if [ -n "$$ossl" ] && [ -x "$$ossl" ]; then "$$ossl" rand -hex "$$1" | tr -d '\r\n'; else od -An -tx1 -N "$$1" /dev/urandom | tr -d ' \t\r\n'; fi; }; \
	for role in read policy-admin mission-operator; do \
	  if [ ! -f "$$af/secrets/aifm-$$role.token" ]; then \
	    printf 'aifm-%s-%s' "$$role" "$$(rand_hex 24)" > "$$af/secrets/aifm-$$role.token"; \
	    chmod 0600 "$$af/secrets/aifm-$$role.token"; \
	  fi; \
	done; \
	k8s_auth_src="$(CFG_K8S)/cluster/authority-tenant-a.json"; \
	k8s_ca_src="$(CFG_K8S)/cluster/ca.pem"; \
	k8s_tok_src="$(CFG_K8S)/cluster/token-tenant-a"; \
	if [ -f "$$k8s_auth_src" ] && [ -f "$$k8s_ca_src" ] && [ -f "$$k8s_tok_src" ]; then \
	  printf '[init] Autorité Kubernetes locale détectée (%s) — couplage Mode 2 AIFM activé.\n' "$(K8S_CONTEXT)"; \
	  cp "$$k8s_auth_src" "$$af/k8s/authority.json"; \
	  cp "$$k8s_ca_src" "$$af/k8s/ca.pem"; \
	  cp "$$k8s_tok_src" "$$af/k8s/api.token"; \
	  chmod 0600 "$$af/k8s/authority.json" "$$af/k8s/ca.pem" "$$af/k8s/api.token"; \
	  k8s_mode="cluster réel ($(K8S_CONTEXT), ai-guard-tenant-a)"; \
	else \
	  printf '[init] Aucun cluster local provisionné via `make k8s-local-up` — autorité loopback locale générée (politiques & audit Mode 2 prêts).\n'; \
	  [ -n "$$ossl" ] && [ -x "$$ossl" ] || { printf '[ERREUR] OpenSSL requis pour générer la CA locale AIFM.\n' >&2; exit 1; }; \
	  if [ ! -f "$$af/k8s/ca.pem" ]; then \
	    printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$$af/k8s/req.cnf"; \
	    "$$ossl" req -config "$$af/k8s/req.cnf" -x509 -newkey rsa:2048 -sha256 -days 7 -noenc \
	      -subj "/CN=ai-guard-aifm-local-ca" -keyout "$$af/k8s/ca.key" -out "$$af/k8s/ca.pem" \
	      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1; \
	    printf 'k8s-local-token-%s' "$$(rand_hex 24)" > "$$af/k8s/api.token"; \
	    chmod 0600 "$$af/k8s/ca.key" "$$af/k8s/ca.pem" "$$af/k8s/api.token"; \
	  fi; \
	  ca_sha=$$($(SHA256_CMD) "$$af/k8s/ca.pem" | awk '{print $$1}'); \
	  printf '{\n  "version": 1,\n  "authority_id": "00000003-0000-4000-8000-000000000001",\n  "endpoint": "https://127.0.0.1:6443/",\n  "cluster_namespace_uid": "11111111-1111-4111-8111-111111111111",\n  "namespace": "aifm-missions",\n  "namespace_uid": "22222222-2222-4222-8222-222222222222",\n  "trust_sha256": "%s"\n}\n' "$$ca_sha" > "$$af/k8s/authority.json"; \
	  chmod 0600 "$$af/k8s/authority.json"; \
	  k8s_mode="loopback hors ligne (lancez \`make k8s-local-up\` pour lier votre cluster)"; \
	fi; \
	printf '{\n  "allowed_argv": [["/usr/bin/id"], ["/bin/pwd"], ["/bin/echo", "sandbox-ok"]],\n  "denied_executables": ["sh", "bash", "sudo", "su", "rm", "dd", "mkfs", "curl", "wget", "docker", "podman", "nsenter", "unshare", "mount", "umount", "reboot", "shutdown"]\n}\n' > "$$af/policy.json"; chmod 0600 "$$af/policy.json"; \
	auth_json=$$(cat "$$af/k8s/authority.json"); \
	printf '{\n  "schema_version": "ai-guard.aifm-config.v1",\n  "tenant_id": "%s",\n  "installation_id": "%s",\n  "state_dir": "%s/state",\n  "max_active_missions": 16,\n  "policy_freshness_window_seconds": 30,\n  "watched_policy_file": "%s/policy.json",\n  "credentials": [\n    {\n      "credential_id": "aifm-read-01",\n      "principal_id": "00000011-0000-4000-8000-000000000001",\n      "tenant_id": "%s",\n      "installation_id": "%s",\n      "role": "read",\n      "token_file": "%s/secrets/aifm-read.token"\n    },\n    {\n      "credential_id": "aifm-policy-admin-01",\n      "principal_id": "00000012-0000-4000-8000-000000000001",\n      "tenant_id": "%s",\n      "installation_id": "%s",\n      "role": "policy_admin",\n      "token_file": "%s/secrets/aifm-policy-admin.token"\n    },\n    {\n      "credential_id": "aifm-mission-operator-01",\n      "principal_id": "00000013-0000-4000-8000-000000000001",\n      "tenant_id": "%s",\n      "installation_id": "%s",\n      "role": "mission_operator",\n      "token_file": "%s/secrets/aifm-mission-operator.token"\n    }\n  ],\n  "kubernetes": {\n    "cluster_id": "local-aifm-cluster",\n    "authority": %s,\n    "ca_file": "%s/k8s/ca.pem",\n    "bearer_token_file": "%s/k8s/api.token",\n    "worker_service_account": "default",\n    "workload_issuer": "https://kubernetes.default.svc.cluster.local",\n    "projected_token_audience": "aifm-c12",\n    "projected_token_expiration_seconds": 600,\n    "gvisor_runtime_class_name": "gvisor",\n    "gvisor_runtime_class_handler": "runsc",\n    "allowed_images": [\n      {\n        "image_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",\n        "image_ref": "registry.internal.example.invalid/aifm/unleash-worker@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"\n      }\n    ]\n  }\n}\n' \
	  "$(AIFM_TENANT_ID)" "$(AIFM_INSTALLATION_ID)" "$$af" "$$af" \
	  "$(AIFM_TENANT_ID)" "$(AIFM_INSTALLATION_ID)" "$$af" \
	  "$(AIFM_TENANT_ID)" "$(AIFM_INSTALLATION_ID)" "$$af" \
	  "$(AIFM_TENANT_ID)" "$(AIFM_INSTALLATION_ID)" "$$af" \
	  "$$auth_json" "$$af" "$$af" > "$$af/aifm-config.json"; \
	chmod 0600 "$$af/aifm-config.json"; \
	for svc in gateway dashboard; do \
	  pidf="$$af/run/$$svc.pid"; \
	  if [ -f "$$pidf" ] && kill -0 "$$(cat "$$pidf")" 2>/dev/null; then \
	    kill "$$(cat "$$pidf")" 2>/dev/null || true; sleep 1; \
	  fi; \
	done; \
	printf '[up] Démarrage gateway Mode 2 AIFM-023 (127.0.0.1:%s) + dashboard UI 2026 (127.0.0.1:%s)...\n' "$(GATEWAY_PORT)" "$(DASHBOARD_PORT)"; \
	nohup "$(AIGUARD_BIN)" gateway \
	  --listen "127.0.0.1:$(GATEWAY_PORT)" \
	  --tenants-file "$$af/native/tenants.json" \
	  --human-sources-manifest "$$af/native/closure/manifest.json" \
	  --human-control-config-revision 1 \
	  --policy "$$af/policy.json" \
	  --jev-backend rust-rules \
	  --aifm-config "$$af/aifm-config.json" \
	  >"$$af/run/gateway.log" 2>&1 </dev/null & echo $$! >"$$af/run/gateway.pid"; \
	nohup "$(AIGUARD_BIN)" dashboard \
	  --listen "127.0.0.1:$(DASHBOARD_PORT)" \
	  --upstream "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --human-source-mode owned_sources --shared-tenants --front-dir "$(CURDIR)/front/dist" \
	  >"$$af/run/dashboard.log" 2>&1 </dev/null & echo $$! >"$$af/run/dashboard.pid"; \
	i=0; until "$(AIGUARD_BIN)" healthcheck --url "http://127.0.0.1:$(GATEWAY_PORT)/healthz" --url "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" >/dev/null 2>&1; do \
	  i=$$((i + 1)); [ "$$i" -lt 30 ] || { printf '[ERREUR] Échec AIFM-023 — consultez %s/run/*.log\n' "$$af" >&2; exit 1; }; \
	  sleep 1; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Environnement MODE 2 AIFM-023 + UI 2026 démarré\n'; \
	printf '================================================================================\n'; \
	printf '  1. Endpoints (loopback) :\n'; \
	printf '     - API AIFM-023    : http://127.0.0.1:%s/api/v1/installations/%s/*\n' "$(GATEWAY_PORT)" "$(AIFM_INSTALLATION_ID)"; \
	printf '     - Dashboard 2026  : http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)"; \
	printf '     - Couplage K8s    : %s\n' "$$k8s_mode"; \
	printf '\n  2. Credentials privés (0600, jamais affichés ici) :\n'; \
	printf '     - Config AIFM     : %s/aifm-config.json (base compagnon: %s/state/aifm_control.sqlite)\n' "$$af" "$$af"; \
	printf '     - Rôles machine   : %s/secrets/aifm-{read,policy-admin,mission-operator}.token\n' "$$af"; \
	printf '     - Jeton humain UI : %s/native/closure/initial-operator/credential\n' "$$af"; \
	printf '\n  3. Test rapide (observation de politique) :\n'; \
	printf '     curl -sS -H "Authorization: Bearer $$(cat %s/secrets/aifm-read.token)" \\\n' "$$af"; \
	printf '       http://127.0.0.1:%s/api/v1/installations/%s/policy-observation\n' "$(GATEWAY_PORT)" "$(AIFM_INSTALLATION_ID)"; \
	printf '\n  4. Arrêt propre : make down-native-local-aifm\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 2d. Broker local owned_execution + managed_clients + egress médié P1/G05
#     (network=none + broker_proxy_v1 + observe + providers.json 0600)
# ---------------------------------------------------------------------------
broker-docker-local: check-docker build-front
	@set -eu; \
	umask 077; \
	[ -f "$(BROKER_ENV_FILE)" ] || { printf '[ERREUR] Fichier .env introuvable : %s (passez BROKER_ENV_FILE=/chemin/0600).\n' "$(BROKER_ENV_FILE)" >&2; exit 1; }; \
	img_id=$$(docker image inspect --format '{{.Id}}' "$(BROKER_IMAGE)" 2>/dev/null || true); \
	[ -n "$$img_id" ] || { printf '[ERREUR] Image worker %s absente sous Docker — lancez d’abord `make build-images-docker ALLOW_ROOTFUL=1`.\n' "$(BROKER_IMAGE)" >&2; exit 1; }; \
	case "$$img_id" in sha256:*) ;; *) img_id="sha256:$$img_id" ;; esac; \
	docker_bin=$$(command -v docker); \
	docker_ep=$${DOCKER_HOST:-$$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || echo 'unix:///var/run/docker.sock')}; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$(CFG_BROKER_DOCKER)" "$(CFG_BROKER_DOCKER)/run"; \
	dir=$$(cd "$(CFG_BROKER_DOCKER)" && pwd -P); \
	stop_svcs() { \
	  for svc in broker dashboard gateway; do \
	    pidf="$$dir/run/$$svc.pid"; \
	    if [ -f "$$pidf" ]; then \
	      pid=$$(cat "$$pidf"); \
	      if [ -n "$$pid" ] && kill -0 "$$pid" 2>/dev/null; then \
	        if [ "$$svc" = "broker" ]; then kill -INT "$$pid" 2>/dev/null || true; else kill "$$pid" 2>/dev/null || true; fi; \
	        i=0; while kill -0 "$$pid" 2>/dev/null && [ "$$i" -lt 10 ]; do sleep 1; i=$$((i + 1)); done; \
	        if kill -0 "$$pid" 2>/dev/null; then \
	          kill "$$pid" 2>/dev/null || true; \
	          i=0; while kill -0 "$$pid" 2>/dev/null && [ "$$i" -lt 5 ]; do sleep 1; i=$$((i + 1)); done; \
	        fi; \
	      fi; \
	      if [ -z "$$pid" ] || ! kill -0 "$$pid" 2>/dev/null; then rm -f "$$pidf"; fi; \
	    fi; \
	  done; \
	}; \
	for svc in broker dashboard gateway; do \
	  pidf="$$dir/run/$$svc.pid"; \
	  if [ -f "$$pidf" ] && kill -0 "$$(cat "$$pidf")" 2>/dev/null; then \
	    printf '[up] %s broker-docker déjà actif (PID %s), arrêt propre...\n' "$$svc" "$$(cat "$$pidf")"; \
	  fi; \
	done; \
	stop_svcs; \
	set -- \
	  --dir "$$dir" \
	  --runtime docker \
	  --runtime-program "$$docker_bin" \
	  --runtime-endpoint "$$docker_ep" \
	  --image "$(BROKER_IMAGE)" \
	  --image-id "$$img_id" \
	  --gateway "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --tenant-id "$(TENANT_ID)" \
	  --operator-name "$(OPERATOR_NAME)" \
	  --operator-organization "$(OPERATOR_ORG)" \
	  --env-file "$(BROKER_ENV_FILE)" \
	  --proxy-port "$(BROKER_PROXY_PORT)" \
	  --codex-model "$(BROKER_CODEX_MODEL)" \
	  --claude-model "$(BROKER_CLAUDE_MODEL)" \
	  --timeout-seconds "$(BROKER_TIMEOUT_SECONDS)"; \
	if [ -n "$(BROKER_SOURCE_DIR)" ]; then set -- "$$@" --source-dir "$(BROKER_SOURCE_DIR)"; fi; \
	if [ "$(ALLOW_ROOTFUL)" = "1" ]; then set -- "$$@" --allow-rootful-runtime; fi; \
	printf '[init] Provisioning owned broker Docker dans %s (agentsandbox broker init-local)...\n' "$$dir"; \
	"$(AIGUARD_BIN)" broker init-local "$$@" >"$$dir/run/init-summary.json"; \
	role=$$(printf 'g-%04x%02x' $$(( $$(date +%s) % 65536 )) $$(( $$$$ % 256 ))); \
	started=0; \
	trap 'if [ "$$started" -eq 1 ]; then stop_svcs; fi' EXIT; \
	printf '[up] Démarrage gateway (127.0.0.1:%s) + dashboard (127.0.0.1:%s) + broker serve owned (Full3 %s)...\n' "$(GATEWAY_PORT)" "$(DASHBOARD_PORT)" "$$role"; \
	started=1; \
	nohup "$(AIGUARD_BIN)" gateway \
	  --listen "127.0.0.1:$(GATEWAY_PORT)" \
	  --human-source-mode owned_sources \
	  --tenants-file "$$dir/native/tenants.json" \
	  --human-sources-manifest "$$dir/native/closure/manifest.json" \
	  --human-control-config-revision 1 \
	  --policy "$(CURDIR)/policies/default.json" \
	  --jev-backend rust-rules \
	  >"$$dir/run/gateway.log" 2>&1 </dev/null & echo $$! >"$$dir/run/gateway.pid"; \
	nohup "$(AIGUARD_BIN)" dashboard \
	  --listen "127.0.0.1:$(DASHBOARD_PORT)" \
	  --upstream "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --human-source-mode owned_sources \
	  --shared-tenants \
	  --front-dir "$(CURDIR)/front/dist" \
	  >"$$dir/run/dashboard.log" 2>&1 </dev/null & echo $$! >"$$dir/run/dashboard.pid"; \
	i=0; until "$(AIGUARD_BIN)" healthcheck --url "http://127.0.0.1:$(GATEWAY_PORT)/healthz" --url "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" >/dev/null 2>&1; do \
	  i=$$((i + 1)); [ "$$i" -lt 30 ] || { printf '[ERREUR] Échec de démarrage gateway/dashboard — consultez %s/run/*.log\n' "$$dir" >&2; exit 1; }; \
	  sleep 1; \
	done; \
	set --; \
	raw="$(BROKER_EGRESS_ALLOW)"; \
	old_ifs=$$IFS; set -f; IFS=,; \
	for dest in $$raw; do \
	  while [ "$${dest#[ 	]}" != "$$dest" ]; do dest=$${dest#[ 	]}; done; \
	  while [ "$${dest%[ 	]}" != "$$dest" ]; do dest=$${dest%[ 	]}; done; \
	  [ -n "$$dest" ] && set -- "$$@" --allow "$$dest"; \
	done; \
	IFS=$$old_ifs; set +f; \
	[ "$$#" -gt 0 ] || { printf '[ERREUR] BROKER_EGRESS_ALLOW vide : fournissez au moins une destination host:port.\n' >&2; exit 1; }; \
	printf '[egress] Installation du plafond tenant E1 (%s)...\n' "$(BROKER_EGRESS_ALLOW)"; \
	"$(AIGUARD_BIN)" broker allow-egress \
	  --gateway "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --token-file "$$dir/native/closure/initial-operator/credential" \
	  "$$@" >"$$dir/run/tenant-egress-policy.json"; \
	nohup "$(AIGUARD_BIN)" broker serve \
	  --config "$$dir/broker-config/registry.json" \
	  --enforcer-full3-new "$$role" \
	  >"$$dir/run/broker.log" 2>&1 </dev/null & echo $$! >"$$dir/run/broker.pid"; \
	sleep 2; \
	kill -0 "$$(cat "$$dir/run/broker.pid")" 2>/dev/null || { printf '[ERREUR] broker serve s’est arrêté au démarrage — consultez %s/run/broker.log\n' "$$dir" >&2; cat "$$dir/run/broker.log" >&2; exit 1; }; \
	printf '%s\n' "$$role" >"$$dir/run/enforcer.role"; \
	started=0; \
	printf '\n================================================================================\n'; \
	printf '  [OK] BROKER OWNED DOCKER démarré (network=none + broker_proxy_v1 + observe)\n'; \
	printf '================================================================================\n'; \
	printf '  1. Endpoints (loopback) :\n'; \
	printf '     - Dashboard OVPT 2026 : http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)"; \
	printf '     - Gateway API         : http://127.0.0.1:%s\n' "$(GATEWAY_PORT)"; \
	printf '     - Proxy egress worker : 127.0.0.1:%s (médié Rust hors worker, network=none)\n' "$(BROKER_PROXY_PORT)"; \
	printf '\n  2. Cibles prêtes à lancer depuis le dashboard :\n'; \
	printf '     - Codex API local       (modèle %s, profil codex-api)\n' "$(BROKER_CODEX_MODEL)"; \
	printf '     - Claude Code API local (modèle %s, profil claude-api)\n' "$(BROKER_CLAUDE_MODEL)"; \
	printf '     - Plafond tenant E1     : %s\n' "$(BROKER_EGRESS_ALLOW)"; \
	printf '\n  3. Jeton opérateur nominatif (16/16 capacités, mode 0600 — jamais affiché ici) :\n'; \
	printf '     - cat "%s/native/closure/initial-operator/credential"\n' "$$dir"; \
	printf '\n  4. Approuver la politique E1 d’une session après lancement depuis l’UI :\n'; \
	printf '     - make broker-allow-session-egress SESSION_ID=<uuid> ALLOW=api.openai.com:443\n'; \
	printf '     - make broker-allow-session-egress SESSION_ID=<uuid> ALLOW=api.anthropic.com:443\n'; \
	printf '\n  5. Journaux & arrêt propre (audit et exports conservés) :\n'; \
	printf '     - tail -f "%s/run/broker.log" "%s/run/gateway.log"\n' "$$dir" "$$dir"; \
	printf '     - make down-broker-docker-local\n'; \
	printf '================================================================================\n\n'

broker-podman-local: check-podman build-front
	@set -eu; \
	umask 077; \
	[ -f "$(BROKER_ENV_FILE)" ] || { printf '[ERREUR] Fichier .env introuvable : %s (passez BROKER_ENV_FILE=/chemin/0600).\n' "$(BROKER_ENV_FILE)" >&2; exit 1; }; \
	img_id=$$("$(PODMAN_BIN)" image inspect --format '{{.Id}}' "$(BROKER_IMAGE)" 2>/dev/null || true); \
	[ -n "$$img_id" ] || { printf '[ERREUR] Image worker %s absente sous Podman — importez-la (`docker save %s | %s load`) ou lancez `make build-images-podman`.\n' "$(BROKER_IMAGE)" "$(BROKER_IMAGE)" "$(PODMAN_BIN)" >&2; exit 1; }; \
	case "$$img_id" in sha256:*) ;; *) img_id="sha256:$$img_id" ;; esac; \
	podman_ep="$(PODMAN_ENDPOINT)"; \
	if [ -z "$$podman_ep" ]; then podman_ep="unix:///run/user/$$(id -u)/podman/podman.sock"; fi; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$(CFG_BROKER_PODMAN)" "$(CFG_BROKER_PODMAN)/run"; \
	dir=$$(cd "$(CFG_BROKER_PODMAN)" && pwd -P); \
	stop_svcs() { \
	  for svc in broker dashboard gateway; do \
	    pidf="$$dir/run/$$svc.pid"; \
	    if [ -f "$$pidf" ]; then \
	      pid=$$(cat "$$pidf"); \
	      if [ -n "$$pid" ] && kill -0 "$$pid" 2>/dev/null; then \
	        if [ "$$svc" = "broker" ]; then kill -INT "$$pid" 2>/dev/null || true; else kill "$$pid" 2>/dev/null || true; fi; \
	        i=0; while kill -0 "$$pid" 2>/dev/null && [ "$$i" -lt 10 ]; do sleep 1; i=$$((i + 1)); done; \
	        if kill -0 "$$pid" 2>/dev/null; then \
	          kill "$$pid" 2>/dev/null || true; \
	          i=0; while kill -0 "$$pid" 2>/dev/null && [ "$$i" -lt 5 ]; do sleep 1; i=$$((i + 1)); done; \
	        fi; \
	      fi; \
	      if [ -z "$$pid" ] || ! kill -0 "$$pid" 2>/dev/null; then rm -f "$$pidf"; fi; \
	    fi; \
	  done; \
	}; \
	for svc in broker dashboard gateway; do \
	  pidf="$$dir/run/$$svc.pid"; \
	  if [ -f "$$pidf" ] && kill -0 "$$(cat "$$pidf")" 2>/dev/null; then \
	    printf '[up] %s broker-podman déjà actif (PID %s), arrêt propre...\n' "$$svc" "$$(cat "$$pidf")"; \
	  fi; \
	done; \
	stop_svcs; \
	set -- \
	  --dir "$$dir" \
	  --runtime podman \
	  --runtime-program "$(PODMAN_BIN)" \
	  --runtime-endpoint "$$podman_ep" \
	  --image "$(BROKER_IMAGE)" \
	  --image-id "$$img_id" \
	  --gateway "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --tenant-id "$(TENANT_ID)" \
	  --operator-name "$(OPERATOR_NAME)" \
	  --operator-organization "$(OPERATOR_ORG)" \
	  --env-file "$(BROKER_ENV_FILE)" \
	  --proxy-port "$(BROKER_PROXY_PORT)" \
	  --codex-model "$(BROKER_CODEX_MODEL)" \
	  --claude-model "$(BROKER_CLAUDE_MODEL)" \
	  --timeout-seconds "$(BROKER_TIMEOUT_SECONDS)"; \
	if [ -n "$(BROKER_SOURCE_DIR)" ]; then set -- "$$@" --source-dir "$(BROKER_SOURCE_DIR)"; fi; \
	if [ "$(ALLOW_ROOTFUL)" = "1" ]; then set -- "$$@" --allow-rootful-runtime; fi; \
	printf '[init] Provisioning owned broker Podman rootless dans %s (agentsandbox broker init-local)...\n' "$$dir"; \
	"$(AIGUARD_BIN)" broker init-local "$$@" >"$$dir/run/init-summary.json"; \
	role=$$(printf 'g-%04x%02x' $$(( $$(date +%s) % 65536 )) $$(( $$$$ % 256 ))); \
	started=0; \
	trap 'if [ "$$started" -eq 1 ]; then stop_svcs; fi' EXIT; \
	printf '[up] Démarrage gateway (127.0.0.1:%s) + dashboard (127.0.0.1:%s) + broker serve owned Podman (Full3 %s)...\n' "$(GATEWAY_PORT)" "$(DASHBOARD_PORT)" "$$role"; \
	started=1; \
	nohup "$(AIGUARD_BIN)" gateway \
	  --listen "127.0.0.1:$(GATEWAY_PORT)" \
	  --human-source-mode owned_sources \
	  --tenants-file "$$dir/native/tenants.json" \
	  --human-sources-manifest "$$dir/native/closure/manifest.json" \
	  --human-control-config-revision 1 \
	  --policy "$(CURDIR)/policies/default.json" \
	  --jev-backend rust-rules \
	  >"$$dir/run/gateway.log" 2>&1 </dev/null & echo $$! >"$$dir/run/gateway.pid"; \
	nohup "$(AIGUARD_BIN)" dashboard \
	  --listen "127.0.0.1:$(DASHBOARD_PORT)" \
	  --upstream "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --human-source-mode owned_sources \
	  --shared-tenants \
	  --front-dir "$(CURDIR)/front/dist" \
	  >"$$dir/run/dashboard.log" 2>&1 </dev/null & echo $$! >"$$dir/run/dashboard.pid"; \
	i=0; until "$(AIGUARD_BIN)" healthcheck --url "http://127.0.0.1:$(GATEWAY_PORT)/healthz" --url "http://127.0.0.1:$(DASHBOARD_PORT)/healthz" >/dev/null 2>&1; do \
	  i=$$((i + 1)); [ "$$i" -lt 30 ] || { printf '[ERREUR] Échec de démarrage gateway/dashboard — consultez %s/run/*.log\n' "$$dir" >&2; exit 1; }; \
	  sleep 1; \
	done; \
	set --; \
	raw="$(BROKER_EGRESS_ALLOW)"; \
	old_ifs=$$IFS; set -f; IFS=,; \
	for dest in $$raw; do \
	  while [ "$${dest#[ 	]}" != "$$dest" ]; do dest=$${dest#[ 	]}; done; \
	  while [ "$${dest%[ 	]}" != "$$dest" ]; do dest=$${dest%[ 	]}; done; \
	  [ -n "$$dest" ] && set -- "$$@" --allow "$$dest"; \
	done; \
	IFS=$$old_ifs; set +f; \
	[ "$$#" -gt 0 ] || { printf '[ERREUR] BROKER_EGRESS_ALLOW vide : fournissez au moins une destination host:port.\n' >&2; exit 1; }; \
	printf '[egress] Installation du plafond tenant E1 (%s)...\n' "$(BROKER_EGRESS_ALLOW)"; \
	"$(AIGUARD_BIN)" broker allow-egress \
	  --gateway "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --token-file "$$dir/native/closure/initial-operator/credential" \
	  "$$@" >"$$dir/run/tenant-egress-policy.json"; \
	nohup "$(AIGUARD_BIN)" broker serve \
	  --config "$$dir/broker-config/registry.json" \
	  --enforcer-full3-new "$$role" \
	  >"$$dir/run/broker.log" 2>&1 </dev/null & echo $$! >"$$dir/run/broker.pid"; \
	sleep 2; \
	kill -0 "$$(cat "$$dir/run/broker.pid")" 2>/dev/null || { printf '[ERREUR] broker serve Podman s’est arrêté au démarrage — consultez %s/run/broker.log\n' "$$dir" >&2; cat "$$dir/run/broker.log" >&2; exit 1; }; \
	printf '%s\n' "$$role" >"$$dir/run/enforcer.role"; \
	started=0; \
	printf '\n================================================================================\n'; \
	printf '  [OK] BROKER OWNED PODMAN ROOTLESS démarré (network=none + broker_proxy_v1 + observe)\n'; \
	printf '================================================================================\n'; \
	printf '  1. Endpoints (loopback) :\n'; \
	printf '     - Dashboard OVPT 2026 : http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)"; \
	printf '     - Gateway API         : http://127.0.0.1:%s\n' "$(GATEWAY_PORT)"; \
	printf '     - Proxy egress worker : 127.0.0.1:%s (médié Rust hors worker, network=none)\n' "$(BROKER_PROXY_PORT)"; \
	printf '\n  2. Cibles prêtes à lancer depuis le dashboard :\n'; \
	printf '     - Codex API local       (modèle %s, profil codex-api)\n' "$(BROKER_CODEX_MODEL)"; \
	printf '     - Claude Code API local (modèle %s, profil claude-api)\n' "$(BROKER_CLAUDE_MODEL)"; \
	printf '     - Plafond tenant E1     : %s\n' "$(BROKER_EGRESS_ALLOW)"; \
	printf '\n  3. Jeton opérateur nominatif (16/16 capacités, mode 0600 — jamais affiché ici) :\n'; \
	printf '     - cat "%s/native/closure/initial-operator/credential"\n' "$$dir"; \
	printf '\n  4. Approuver la politique E1 d’une session après lancement depuis l’UI :\n'; \
	printf '     - make broker-allow-session-egress SESSION_ID=<uuid> ALLOW=api.openai.com:443\n'; \
	printf '     - make broker-allow-session-egress SESSION_ID=<uuid> ALLOW=api.anthropic.com:443\n'; \
	printf '\n  5. Journaux & arrêt propre (audit et exports conservés) :\n'; \
	printf '     - tail -f "%s/run/broker.log" "%s/run/gateway.log"\n' "$$dir" "$$dir"; \
	printf '     - make down-broker-podman-local\n'; \
	printf '================================================================================\n\n'

broker-allow-session-egress: build-cli
	@set -eu; \
	[ -n "$(SESSION_ID)" ] || { printf '[ERREUR] SESSION_ID requis : make broker-allow-session-egress SESSION_ID=<uuid> ALLOW=api.openai.com:443\n' >&2; exit 1; }; \
	cred=""; \
	if [ "$(BROKER_RUNTIME)" = "docker" ]; then \
	  cred="$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential"; \
	elif [ "$(BROKER_RUNTIME)" = "podman" ]; then \
	  cred="$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_BROKER_DOCKER)/run/gateway.pid" ] && kill -0 "$$(cat "$(CFG_BROKER_DOCKER)/run/gateway.pid")" 2>/dev/null; then \
	  cred="$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_BROKER_PODMAN)/run/gateway.pid" ] && kill -0 "$$(cat "$(CFG_BROKER_PODMAN)/run/gateway.pid")" 2>/dev/null; then \
	  cred="$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential"; \
	fi; \
	[ -n "$$cred" ] && [ -f "$$cred" ] || { printf '[ERREUR] Aucun broker owned initialisé sous %s — lancez d’abord `make broker-docker-local` ou `make broker-podman-local`.\n' "$(AIGUARD_CONFIG)" >&2; exit 1; }; \
	cred_dir=$$(cd "$$(dirname "$$cred")" && pwd -P); \
	cred="$$cred_dir/$$(basename "$$cred")"; \
	set --; \
	raw="$(ALLOW)"; \
	old_ifs=$$IFS; set -f; IFS=,; \
	for dest in $$raw; do \
	  while [ "$${dest#[ 	]}" != "$$dest" ]; do dest=$${dest#[ 	]}; done; \
	  while [ "$${dest%[ 	]}" != "$$dest" ]; do dest=$${dest%[ 	]}; done; \
	  [ -n "$$dest" ] && set -- "$$@" --allow "$$dest"; \
	done; \
	IFS=$$old_ifs; set +f; \
	[ "$$#" -gt 0 ] || { printf '[ERREUR] ALLOW vide : fournissez au moins une destination host:port.\n' >&2; exit 1; }; \
	"$(AIGUARD_BIN)" broker allow-egress \
	  --gateway "http://127.0.0.1:$(GATEWAY_PORT)" \
	  --token-file "$$cred" \
	  --session "$(SESSION_ID)" \
	  "$$@"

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

podman-local-sqlite-rules: podman-local-sqlite
	@set -eu; \
	printf '[up] Application de l’overlay rust-rules sous Podman (0 clé API, 0 egress réseau)...\n'; \
	AGENTSANDBOX_CONFIG_DIR="$(CFG_PODMAN_SQLITE)" \
	AI_GUARD_CONTROL_IMAGE="$(CONTROL_IMAGE)" \
	AI_GUARD_GATEWAY_PORT="$(GATEWAY_PORT)" \
	AI_GUARD_DASHBOARD_PORT="$(DASHBOARD_PORT)" \
	"$(PODMAN_BIN)" compose -p "$(STACK_PODMAN_SQLITE)" \
	  -f deploy/podman/compose.yaml \
	  -f deploy/docker/compose.jev-rules.example.yaml \
	  up -d --no-build --pull never gateway dashboard ingress; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Overlay JEV RUST-RULES activé sous Podman (%s)\n' "$(STACK_PODMAN_SQLITE)"; \
	printf '================================================================================\n'; \
	printf '  - Dashboard / Gateway : http://127.0.0.1:%s  /  http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)" "$(GATEWAY_PORT)"; \
	printf '  - Jeton opérateur     : %s/native-local/credential\n' "$(CFG_PODMAN_SQLITE)"; \
	printf '  - Moteur actif        : rust-rules (déterministe hors ligne, sans LLM ni egress)\n'; \
	printf '  - Arrêt propre        : make down-podman-local-sqlite\n'; \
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

podman-local-sqlite-jev: podman-local-sqlite
	@set -eu; \
	if [ -z "$(JEV_KEY_FILE)" ] || [ ! -f "$(JEV_KEY_FILE)" ]; then \
	  printf '[ERREUR] Fournissez un fichier clé privé (mode 0600) via JEV_KEY_FILE=/chemin/jev.key\n' >&2; \
	  printf '         Exemple : make podman-local-sqlite-jev JEV_KEY_FILE=$$HOME/.secrets/jev.key\n' >&2; \
	  exit 1; \
	fi; \
	printf '[init] Projection sécurisée de mounted-secrets/jev (0444 dans dossier privé 0700)...\n'; \
	install -m 0444 "$(JEV_KEY_FILE)" "$(CFG_PODMAN_SQLITE)/mounted-secrets/jev"; \
	printf '[up] Application de l’overlay Jev TypeSafe sous Podman (%s, modèle %s)...\n' "$(JEV_URL)" "$(JEV_MODEL)"; \
	AGENTSANDBOX_CONFIG_DIR="$(CFG_PODMAN_SQLITE)" \
	AI_GUARD_CONTROL_IMAGE="$(CONTROL_IMAGE)" \
	AI_GUARD_GATEWAY_PORT="$(GATEWAY_PORT)" \
	AI_GUARD_DASHBOARD_PORT="$(DASHBOARD_PORT)" \
	JEV_URL="$(JEV_URL)" \
	JEV_MODEL="$(JEV_MODEL)" \
	"$(PODMAN_BIN)" compose -p "$(STACK_PODMAN_SQLITE)" \
	  -f deploy/podman/compose.yaml \
	  -f deploy/docker/compose.jev.example.yaml \
	  up -d --no-build --pull never gateway dashboard ingress; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Overlay JEV TYPESAFE activé sous Podman (%s)\n' "$(STACK_PODMAN_SQLITE)"; \
	printf '================================================================================\n'; \
	printf '  - Dashboard / Gateway : http://127.0.0.1:%s  /  http://127.0.0.1:%s\n' "$(DASHBOARD_PORT)" "$(GATEWAY_PORT)"; \
	printf '  - Endpoint Jev        : %s (modèle demandé : %s)\n' "$(JEV_URL)" "$(JEV_MODEL)"; \
	printf '  - Secret projeté      : %s/mounted-secrets/jev (gateway uniquement, jamais dans workers)\n' "$(CFG_PODMAN_SQLITE)"; \
	printf '  - Arrêt propre        : make down-podman-local-sqlite\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 7. IA locale conteneurisée (Qwen2.5-0.5B-Instruct Q4_K_M, <= 1 Go RAM)
# ---------------------------------------------------------------------------
docker-local-qwen: build-images-docker
	@set -eu; \
	printf '[build] Validation et construction de l’image IA locale Qwen2.5-0.5B (~491 Mo au 1er build)...\n'; \
	docker compose --env-file .env.exemple.local-qwen -p "$(STACK_LOCAL_AI)" -f deploy/local-ai/compose.yaml config --quiet; \
	if [ "$(FORCE_REBUILD)" = "1" ] || ! docker image inspect ai-guard-local-ai:qwen2.5-0.5b-q4km >/dev/null 2>&1; then \
	  docker compose --env-file .env.exemple.local-qwen -p "$(STACK_LOCAL_AI)" -f deploy/local-ai/compose.yaml build model; \
	else \
	  printf '[build] Image ai-guard-local-ai:qwen2.5-0.5b-q4km déjà présente (passez FORCE_REBUILD=1 pour reconstruire).\n'; \
	fi; \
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

podman-local-qwen: build-images-podman
	@set -eu; \
	printf '[build] Validation et construction de l’image IA locale Qwen2.5-0.5B sous Podman...\n'; \
	"$(PODMAN_BIN)" compose --env-file .env.exemple.local-qwen -p "$(STACK_PODMAN_LOCAL_AI)" -f deploy/local-ai/compose.yaml config --quiet; \
	if [ "$(FORCE_REBUILD)" = "1" ] || ! "$(PODMAN_BIN)" image inspect ai-guard-local-ai:qwen2.5-0.5b-q4km >/dev/null 2>&1; then \
	  "$(PODMAN_BIN)" compose --env-file .env.exemple.local-qwen -p "$(STACK_PODMAN_LOCAL_AI)" -f deploy/local-ai/compose.yaml build model; \
	else \
	  printf '[build] Image ai-guard-local-ai:qwen2.5-0.5b-q4km déjà présente sous Podman (FORCE_REBUILD=1 pour reconstruire).\n'; \
	fi; \
	printf '[up] Démarrage Qwen2.5-0.5B sous Podman + relais loopback 127.0.0.1:%s...\n' "$(LOCAL_AI_PORT)"; \
	AI_GUARD_CONTROL_IMAGE="$(CONTROL_IMAGE)" AI_GUARD_LOCAL_AI_PORT="$(LOCAL_AI_PORT)" \
	"$(PODMAN_BIN)" compose --env-file .env.exemple.local-qwen -p "$(STACK_PODMAN_LOCAL_AI)" -f deploy/local-ai/compose.yaml up --no-build -d; \
	printf '[up] Attente du healthcheck du modèle (jusqu’à 90s au démarrage à froid)...\n'; \
	i=0; until "$(AIGUARD_BIN)" healthcheck --url "http://127.0.0.1:$(LOCAL_AI_PORT)/health" >/dev/null 2>&1; do \
	  i=$$((i + 1)); [ "$$i" -lt 45 ] || { printf '[ERREUR] Modèle local Podman non prêt — vérifiez %s compose -p %s -f deploy/local-ai/compose.yaml ps\n' "$(PODMAN_BIN)" "$(STACK_PODMAN_LOCAL_AI)" >&2; exit 1; }; \
	  sleep 2; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] IA LOCALE QWEN2.5-0.5B démarrée sous PODMAN (<= 1 Go RAM, 0 clé API)\n'; \
	printf '================================================================================\n'; \
	printf '  - Santé / OpenAI API  : http://127.0.0.1:%s/health  |  /v1/chat/completions\n' "$(LOCAL_AI_PORT)"; \
	printf '  - Modèle              : qwen2.5-0.5b-q4km\n'; \
	printf '  - Arrêt propre        : make down-podman-local-qwen\n'; \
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
	printf '[build] Préparation des images locales SSO (%s et %s, jobs=%s)...\n' "$(SSO_CONTROL_IMAGE)" "$(SSO_IDP_IMAGE)" "$(BUILD_JOBS)"; \
	if [ "$(FORCE_REBUILD)" = "1" ] || ! docker image inspect "$(SSO_CONTROL_IMAGE)" >/dev/null 2>&1; then \
	  if [ "$(FORCE_REBUILD)" != "1" ] && docker image inspect "$(CONTROL_IMAGE)" >/dev/null 2>&1; then \
	    printf '[build] Réutilisation de %s -> %s (FORCE_REBUILD=1 pour reconstruire).\n' "$(CONTROL_IMAGE)" "$(SSO_CONTROL_IMAGE)"; \
	    docker tag "$(CONTROL_IMAGE)" "$(SSO_CONTROL_IMAGE)"; \
	  else \
	    docker build --build-arg CARGO_BUILD_JOBS="$(BUILD_JOBS)" -f images/control.Dockerfile -t "$(SSO_CONTROL_IMAGE)" .; \
	  fi; \
	fi; \
	if [ "$(FORCE_REBUILD)" = "1" ] || ! docker image inspect "$(SSO_IDP_IMAGE)" >/dev/null 2>&1; then \
	  docker build -f deploy/keycloak-demo/Dockerfile -t "$(SSO_IDP_IMAGE)" deploy/keycloak-demo; \
	fi; \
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
	if [ "$(FORCE_REBUILD)" = "1" ] || ! "$(PODMAN_BIN)" image inspect "$(SSO_CONTROL_IMAGE)" >/dev/null 2>&1; then \
	  if [ "$(FORCE_REBUILD)" != "1" ] && "$(PODMAN_BIN)" image inspect "$(CONTROL_IMAGE)" >/dev/null 2>&1; then \
	    printf '[build] Réutilisation de %s -> %s sous Podman (FORCE_REBUILD=1 pour reconstruire).\n' "$(CONTROL_IMAGE)" "$(SSO_CONTROL_IMAGE)"; \
	    "$(PODMAN_BIN)" tag "$(CONTROL_IMAGE)" "$(SSO_CONTROL_IMAGE)"; \
	  else \
	    "$(PODMAN_BIN)" build --build-arg CARGO_BUILD_JOBS="$(BUILD_JOBS)" -f images/control.Dockerfile -t "$(SSO_CONTROL_IMAGE)" .; \
	  fi; \
	fi; \
	if [ "$(FORCE_REBUILD)" = "1" ] || ! "$(PODMAN_BIN)" image inspect "$(SSO_IDP_IMAGE)" >/dev/null 2>&1; then \
	  "$(PODMAN_BIN)" build -f deploy/keycloak-demo/Dockerfile -t "$(SSO_IDP_IMAGE)" deploy/keycloak-demo; \
	fi; \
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
	i=0; until (nc -z 127.0.0.1 "$(MYSQL_PORT)" >/dev/null 2>&1 || bash -c 'exec 3<>/dev/tcp/127.0.0.1/$$1' _ "$(MYSQL_PORT)" >/dev/null 2>&1); do \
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
	i=0; until (nc -z 127.0.0.1 "$(MYSQL_PORT)" >/dev/null 2>&1 || bash -c 'exec 3<>/dev/tcp/127.0.0.1/$$1' _ "$(MYSQL_PORT)" >/dev/null 2>&1); do \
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

podman-local-mysql-tls: check-podman $(CFG_MYSQL)/.pki-ready
	@set -eu; \
	digest="$(MYSQL_IMAGE_DIGEST)"; \
	if [ -z "$$digest" ]; then \
	  digest=$$("$(PODMAN_BIN)" inspect --format '{{index .RepoDigests 0}}' docker.io/library/mysql:8.4 2>/dev/null | sed -n 's/.*@sha256:\([0-9a-f]\{64\}\)$$/\1/p' || true); \
	fi; \
	if [ -z "$$digest" ]; then \
	  digest=$$("$(PODMAN_BIN)" images --digests --format '{{.Repository}} {{.Digest}}' 2>/dev/null | awk '$$1 ~ /mysql$$/ && $$2 ~ /^sha256:[0-9a-f]{64}$$/ {sub(/^sha256:/, "", $$2); print $$2; exit}'); \
	fi; \
	if [ -z "$$digest" ]; then \
	  printf '[ERREUR] Aucune image mysql@sha256:<digest> trouvée sous Podman (pull_policy: never).\n' >&2; \
	  printf '         Exécutez une fois `%s pull docker.io/library/mysql:8.4` puis relancez (ou passez MYSQL_IMAGE_DIGEST=<64hex>).\n' "$(PODMAN_BIN)" >&2; \
	  exit 1; \
	fi; \
	printf '[up] Démarrage MySQL 8.4 Podman TLSv1.3 (REQUIRE SSL) sur 127.0.0.1:%s...\n' "$(MYSQL_PORT)"; \
	QA_MYSQL_PRIVATE_DIR="$(CFG_MYSQL)" QA_MYSQL_PROJECT="$(STACK_PODMAN_MYSQL)" QA_MYSQL_PORT="$(MYSQL_PORT)" QA_MYSQL_IMAGE_DIGEST="$$digest" \
	  "$(PODMAN_BIN)" compose -p "$(STACK_PODMAN_MYSQL)" -f tests/e2e/mysql/compose.yaml --profile mysql-password up -d mysql-password; \
	i=0; until (nc -z 127.0.0.1 "$(MYSQL_PORT)" >/dev/null 2>&1 || bash -c 'exec 3<>/dev/tcp/127.0.0.1/$$1' _ "$(MYSQL_PORT)" >/dev/null 2>&1); do \
	  i=$$((i + 1)); [ "$$i" -lt 60 ] || { printf '[ERREUR] MySQL Podman non joignable sur 127.0.0.1:%s\n' "$(MYSQL_PORT)" >&2; exit 1; }; \
	  sleep 1; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] MySQL 8.4 Podman TLSv1.3 (REQUIRE SSL) prêt sur 127.0.0.1:%s\n' "$(MYSQL_PORT)"; \
	printf '================================================================================\n'; \
	printf '  - Hôte / Port TCP     : localhost:%s (TLS obligatoire, 0 connexion en clair)\n' "$(MYSQL_PORT)"; \
	printf '  - Compte QA           : qa_probe  |  CA publique : %s/ca/ca.pem\n' "$(CFG_MYSQL)"; \
	printf '  - Mot de passe (0444) : %s/password/probe.password\n' "$(CFG_MYSQL)"; \
	printf '  - Arrêt propre        : make down-podman-local-mysql\n'; \
	printf '================================================================================\n\n'

podman-local-mysql-mtls: check-podman $(CFG_MYSQL)/.pki-ready
	@set -eu; \
	digest="$(MYSQL_IMAGE_DIGEST)"; \
	if [ -z "$$digest" ]; then \
	  digest=$$("$(PODMAN_BIN)" inspect --format '{{index .RepoDigests 0}}' docker.io/library/mysql:8.4 2>/dev/null | sed -n 's/.*@sha256:\([0-9a-f]\{64\}\)$$/\1/p' || true); \
	fi; \
	if [ -z "$$digest" ]; then \
	  digest=$$("$(PODMAN_BIN)" images --digests --format '{{.Repository}} {{.Digest}}' 2>/dev/null | awk '$$1 ~ /mysql$$/ && $$2 ~ /^sha256:[0-9a-f]{64}$$/ {sub(/^sha256:/, "", $$2); print $$2; exit}'); \
	fi; \
	if [ -z "$$digest" ]; then \
	  printf '[ERREUR] Aucune image mysql@sha256:<digest> trouvée sous Podman. Lancez `%s pull docker.io/library/mysql:8.4` ou passez MYSQL_IMAGE_DIGEST=<64hex>.\n' "$(PODMAN_BIN)" >&2; \
	  exit 1; \
	fi; \
	printf '[up] Démarrage MySQL 8.4 Podman mTLS X.509 (REQUIRE X509) sur 127.0.0.1:%s...\n' "$(MYSQL_PORT)"; \
	QA_MYSQL_PRIVATE_DIR="$(CFG_MYSQL)" QA_MYSQL_PROJECT="$(STACK_PODMAN_MYSQL)" QA_MYSQL_PORT="$(MYSQL_PORT)" QA_MYSQL_IMAGE_DIGEST="$$digest" \
	  "$(PODMAN_BIN)" compose -p "$(STACK_PODMAN_MYSQL)" -f tests/e2e/mysql/compose.yaml --profile mysql-mtls up -d mysql-mtls; \
	i=0; until (nc -z 127.0.0.1 "$(MYSQL_PORT)" >/dev/null 2>&1 || bash -c 'exec 3<>/dev/tcp/127.0.0.1/$$1' _ "$(MYSQL_PORT)" >/dev/null 2>&1); do \
	  i=$$((i + 1)); [ "$$i" -lt 60 ] || { printf '[ERREUR] MySQL Podman mTLS non joignable sur 127.0.0.1:%s\n' "$(MYSQL_PORT)" >&2; exit 1; }; \
	  sleep 1; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] MySQL 8.4 Podman mTLS X.509 (REQUIRE X509) prêt sur 127.0.0.1:%s\n' "$(MYSQL_PORT)"; \
	printf '================================================================================\n'; \
	printf '  - Hôte / Port TCP     : localhost:%s (TLSv1.3 + certificat client X.509 obligatoires)\n' "$(MYSQL_PORT)"; \
	printf '  - CA publique         : %s/ca/ca.pem\n' "$(CFG_MYSQL)"; \
	printf '  - Certificat client   : %s/client/probe.pem  |  Clé privée : %s/client/probe.key\n' "$(CFG_MYSQL)" "$(CFG_MYSQL)"; \
	printf '  - Mot de passe        : %s/mtls/probe.password\n' "$(CFG_MYSQL)"; \
	printf '  - Arrêt propre        : make down-podman-local-mysql\n'; \
	printf '================================================================================\n\n'

# ---------------------------------------------------------------------------
# 10. Kubernetes (macOS docker-desktop / Linux kind|minikube|k3s)
# ---------------------------------------------------------------------------
k8s-preflight: check-k8s build-cli
	@set -eu; \
	kubectl --context "$(K8S_CONTEXT)" version; \
	kubectl --context "$(K8S_CONTEXT)" get nodes -o wide; \
	kubectl --context "$(K8S_CONTEXT)" -n kube-system get daemonsets -o wide; \
	kubectl --context "$(K8S_CONTEXT)" get storageclasses; \
	kubectl --context "$(K8S_CONTEXT)" get csidrivers; \
	printf '\n[k8s] Rendu Kustomize hors ligne (0 mutation du cluster)...\n'; \
	for dir in csi-hostpath storage control tenant/tenant-a tenant/tenant-b; do \
	  kubectl kustomize "deploy/kubernetes/docker-desktop/$$dir" >/dev/null; \
	  printf '  - kustomize OK : deploy/kubernetes/docker-desktop/%s\n' "$$dir"; \
	done; \
	driver_sha=$$($(SHA256_CMD) deploy/kubernetes/docker-desktop/csi-hostpath/csi-hostpath-driverinfo.yaml | awk '{print $$1}'); \
	expected_sha="464307265464b77189bd4b339774cd2de69589458a62a740028b248f248c7e9a"; \
	[ "$$driver_sha" = "$$expected_sha" ] || { printf '[ERREUR] SHA-256 csi-hostpath-driverinfo.yaml inattendu : %s\n' "$$driver_sha" >&2; exit 1; }; \
	printf '  - SHA-256 csi-hostpath-driverinfo.yaml vérifié (%s)\n' "$$driver_sha"; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Prévol Kubernetes lecture seule terminé sur "%s" (0 objet créé)\n' "$(K8S_CONTEXT)"; \
	printf '================================================================================\n'; \
	printf '  Étapes suivantes disponibles :\n'; \
	printf '  - Inspection légère + doctor : make k8s-local-inspect PROFILE=%s K8S_CONTEXT=%s\n' "$(PROFILE)" "$(K8S_CONTEXT)"; \
	printf '  - Recette multi-tenant (A/B) : make k8s-local-up PROFILE=%s K8S_CONTEXT=%s\n' "$(PROFILE)" "$(K8S_CONTEXT)"; \
	printf '  - Test CNI NetworkPolicy     : make k8s-local-test-netpol K8S_CONTEXT=%s\n' "$(K8S_CONTEXT)"; \
	printf '  - Documentation              : deploy/kubernetes/docker-desktop/README.fr.md\n'; \
	printf '================================================================================\n\n'

k8s-local-inspect: check-k8s build-cli
	@set -eu; \
	umask 077; \
	kdir="$(CFG_K8S)/inspect"; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$(CFG_K8S)" "$$kdir"; \
	if ! kubectl --context "$(K8S_CONTEXT)" get namespace ai-guard-preflight >/dev/null 2>&1; then \
	  printf '[k8s] Création du profil d’inspection lecture seule (deploy/kubernetes/local-inspection.json)...\n'; \
	  kubectl --context "$(K8S_CONTEXT)" --request-timeout=10s create -f deploy/kubernetes/local-inspection.json; \
	else \
	  printf '[k8s] Namespace ai-guard-preflight déjà présent (conservé sans écrasement).\n'; \
	fi; \
	if [ "$(K8S_ENABLE_PREFLIGHT_CREATE)" = "1" ]; then \
	  if ! kubectl --context "$(K8S_CONTEXT)" -n ai-guard-preflight get role ai-guard-local-preflight >/dev/null 2>&1; then \
	    printf '[k8s] Ajout explicite du Role create pods (deploy/kubernetes/local-preflight.json)...\n'; \
	    kubectl --context "$(K8S_CONTEXT)" --request-timeout=10s create -f deploy/kubernetes/local-preflight.json; \
	  fi; \
	fi; \
	ca_b64=$$(kubectl config view --raw --minify --context "$(K8S_CONTEXT)" -o jsonpath='{.clusters[0].cluster.certificate-authority-data}'); \
	ca_path=$$(kubectl config view --raw --minify --context "$(K8S_CONTEXT)" -o jsonpath='{.clusters[0].cluster.certificate-authority}'); \
	rm -f "$$kdir/ca.pem" "$$kdir/token" "$$kdir/authority.json"; \
	if [ -n "$$ca_b64" ]; then \
	  printf '%s' "$$ca_b64" | base64 --decode > "$$kdir/ca.pem" 2>/dev/null || printf '%s' "$$ca_b64" | base64 -D > "$$kdir/ca.pem"; \
	elif [ -n "$$ca_path" ] && [ -f "$$ca_path" ]; then \
	  cp "$$ca_path" "$$kdir/ca.pem"; \
	else \
	  printf '[ERREUR] Impossible d’extraire le CA public du contexte kubectl "%s".\n' "$(K8S_CONTEXT)" >&2; exit 1; \
	fi; \
	chmod 0600 "$$kdir/ca.pem"; \
	kubectl --context "$(K8S_CONTEXT)" --request-timeout=10s --namespace ai-guard-preflight \
	  create token ai-guard-inspector --duration=10m --allow-missing-template-keys=false \
	  -o jsonpath='{.status.token}' > "$$kdir/token"; \
	chmod 0600 "$$kdir/token"; \
	endpoint=$$(kubectl config view --minify --context "$(K8S_CONTEXT)" -o jsonpath='{.clusters[0].cluster.server}'); \
	ks_uid=$$(kubectl --context "$(K8S_CONTEXT)" get namespace kube-system -o jsonpath='{.metadata.uid}'); \
	ns_uid=$$(kubectl --context "$(K8S_CONTEXT)" get namespace ai-guard-preflight -o jsonpath='{.metadata.uid}'); \
	ca_sha=$$($(SHA256_CMD) "$$kdir/ca.pem" | awk '{print $$1}'); \
	printf '{\n  "version": 1,\n  "authority_id": "10000000-0000-4000-8000-000000000001",\n  "endpoint": "%s/",\n  "cluster_namespace_uid": "%s",\n  "namespace": "ai-guard-preflight",\n  "namespace_uid": "%s",\n  "trust_sha256": "%s"\n}\n' "$${endpoint%/}" "$$ks_uid" "$$ns_uid" "$$ca_sha" > "$$kdir/authority.json"; \
	chmod 0600 "$$kdir/authority.json"; \
	printf '[k8s] Exécution de `agentsandbox kubernetes doctor --check-permissions`...\n'; \
	"$(AIGUARD_BIN)" kubernetes doctor \
	  --authority-file "$$kdir/authority.json" \
	  --ca-file "$$kdir/ca.pem" \
	  --token-file "$$kdir/token" \
	  --check-permissions; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Inspection Kubernetes + doctor vérifiés sur "%s"\n' "$(K8S_CONTEXT)"; \
	printf '================================================================================\n'; \
	printf '  - Fichier d’autorité (0600) : %s/authority.json\n' "$$kdir"; \
	printf '  - CA publique (0600)        : %s/ca.pem\n' "$$kdir"; \
	printf '  - Jeton éphémère 10m (0600) : %s/token (jamais affiché ici)\n' "$$kdir"; \
	printf '  - Relancer doctor           : make k8s-local-doctor PROFILE=%s K8S_CONTEXT=%s\n' "$(PROFILE)" "$(K8S_CONTEXT)"; \
	printf '  - Désinstaller proprement   : make down-k8s-local K8S_CONTEXT=%s\n' "$(K8S_CONTEXT)"; \
	printf '================================================================================\n\n'

k8s-local-up: check-k8s build-cli
	@set -eu; \
	umask 077; \
	kdir="$(CFG_K8S)/cluster"; \
	mkdir -m 0700 -p "$(AIGUARD_CONFIG)" "$(CFG_K8S)" "$$kdir"; \
	printf '[k8s] 1/5 Application du driver CSI hostpath (ai-guard-csi-hostpath)...\n'; \
	kubectl --context "$(K8S_CONTEXT)" apply --server-side --field-manager=ai-guard-docker-desktop-recipe -k deploy/kubernetes/docker-desktop/csi-hostpath; \
	kubectl --context "$(K8S_CONTEXT)" -n ai-guard-csi-hostpath rollout status statefulset/csi-hostpathplugin --timeout=300s; \
	printf '[k8s] 2/5 Application de la StorageClass ai-guard-rwop (ReadWriteOncePod)...\n'; \
	kubectl --context "$(K8S_CONTEXT)" apply --server-side --field-manager=ai-guard-docker-desktop-recipe -k deploy/kubernetes/docker-desktop/storage; \
	printf '[k8s] 3/5 Application du namespace ai-guard-control (ResourceQuota pods=0 + brokers A/B)...\n'; \
	kubectl --context "$(K8S_CONTEXT)" apply --server-side --field-manager=ai-guard-docker-desktop-recipe -k deploy/kubernetes/docker-desktop/control; \
	printf '[k8s] 4/5 Application des namespaces tenants restreints + NetworkPolicy default-deny...\n'; \
	kubectl --context "$(K8S_CONTEXT)" apply --server-side --field-manager=ai-guard-docker-desktop-recipe -k deploy/kubernetes/docker-desktop/tenant/tenant-a; \
	kubectl --context "$(K8S_CONTEXT)" apply --server-side --field-manager=ai-guard-docker-desktop-recipe -k deploy/kubernetes/docker-desktop/tenant/tenant-b; \
	printf '[k8s] 5/5 Vérification RBAC + préparation autorités & doctor pour tenant-a et tenant-b...\n'; \
	kubectl --context "$(K8S_CONTEXT)" auth can-i get pods -n ai-guard-tenant-a --as=system:serviceaccount:ai-guard-control:broker-tenant-a >/dev/null; \
	if kubectl --context "$(K8S_CONTEXT)" auth can-i get pods -n ai-guard-tenant-b --as=system:serviceaccount:ai-guard-control:broker-tenant-a >/dev/null 2>&1; then \
	  printf '[ERREUR] Isolation RBAC cassée : broker-tenant-a accède à ai-guard-tenant-b !\n' >&2; exit 1; \
	fi; \
	ca_b64=$$(kubectl config view --raw --minify --context "$(K8S_CONTEXT)" -o jsonpath='{.clusters[0].cluster.certificate-authority-data}'); \
	ca_path=$$(kubectl config view --raw --minify --context "$(K8S_CONTEXT)" -o jsonpath='{.clusters[0].cluster.certificate-authority}'); \
	rm -f "$$kdir/ca.pem"; \
	if [ -n "$$ca_b64" ]; then \
	  printf '%s' "$$ca_b64" | base64 --decode > "$$kdir/ca.pem" 2>/dev/null || printf '%s' "$$ca_b64" | base64 -D > "$$kdir/ca.pem"; \
	elif [ -n "$$ca_path" ] && [ -f "$$ca_path" ]; then \
	  cp "$$ca_path" "$$kdir/ca.pem"; \
	else \
	  printf '[ERREUR] Impossible d’extraire le CA public du contexte "%s".\n' "$(K8S_CONTEXT)" >&2; exit 1; \
	fi; \
	chmod 0600 "$$kdir/ca.pem"; \
	endpoint=$$(kubectl config view --minify --context "$(K8S_CONTEXT)" -o jsonpath='{.clusters[0].cluster.server}'); \
	ks_uid=$$(kubectl --context "$(K8S_CONTEXT)" get namespace kube-system -o jsonpath='{.metadata.uid}'); \
	ca_sha=$$($(SHA256_CMD) "$$kdir/ca.pem" | awk '{print $$1}'); \
	for pair in "tenant-a:20000000-0000-4000-8000-00000000000a" "tenant-b:20000000-0000-4000-8000-00000000000b"; do \
	  t=$${pair%%:*}; aid=$${pair##*:}; ns="ai-guard-$$t"; sa="broker-$$t"; \
	  rm -f "$$kdir/token-$$t" "$$kdir/authority-$$t.json"; \
	  kubectl --context "$(K8S_CONTEXT)" --request-timeout=10s --namespace ai-guard-control \
	    create token "$$sa" --duration=1h --allow-missing-template-keys=false \
	    -o jsonpath='{.status.token}' > "$$kdir/token-$$t"; \
	  chmod 0600 "$$kdir/token-$$t"; \
	  ns_uid=$$(kubectl --context "$(K8S_CONTEXT)" get namespace "$$ns" -o jsonpath='{.metadata.uid}'); \
	  printf '{\n  "version": 1,\n  "authority_id": "%s",\n  "endpoint": "%s/",\n  "cluster_namespace_uid": "%s",\n  "namespace": "%s",\n  "namespace_uid": "%s",\n  "trust_sha256": "%s"\n}\n' "$$aid" "$${endpoint%/}" "$$ks_uid" "$$ns" "$$ns_uid" "$$ca_sha" > "$$kdir/authority-$$t.json"; \
	  chmod 0600 "$$kdir/authority-$$t.json"; \
	  printf '\n--- agentsandbox kubernetes doctor (%s) ---\n' "$$ns"; \
	  "$(AIGUARD_BIN)" kubernetes doctor \
	    --authority-file "$$kdir/authority-$$t.json" \
	    --ca-file "$$kdir/ca.pem" \
	    --token-file "$$kdir/token-$$t" \
	    --check-permissions; \
	done; \
	printf '\n================================================================================\n'; \
	printf '  [OK] Recette Kubernetes multi-tenant prête sur "%s" (CSI + RWOP + tenant A/B)\n' "$(K8S_CONTEXT)"; \
	printf '================================================================================\n'; \
	printf '  1. Objets cluster actifs :\n'; \
	printf '     - CSI / Stockage : ai-guard-csi-hostpath + StorageClass ai-guard-rwop (RWOP)\n'; \
	printf '     - Contrôle RBAC  : ai-guard-control (pods=0, broker-tenant-a, broker-tenant-b)\n'; \
	printf '     - Tenants isolés : ai-guard-tenant-a & ai-guard-tenant-b (PSS restricted + default-deny)\n'; \
	printf '\n  2. Autorités & jetons éphémères 1h (mode 0600, jamais affichés ici) :\n'; \
	printf '     - Tenant A : %s/authority-tenant-a.json  |  %s/token-tenant-a\n' "$$kdir" "$$kdir"; \
	printf '     - Tenant B : %s/authority-tenant-b.json  |  %s/token-tenant-b\n' "$$kdir" "$$kdir"; \
	printf '     - CA       : %s/ca.pem\n' "$$kdir"; \
	printf '\n  3. Étapes suivantes :\n'; \
	printf '     - Tester l’application CNI NetworkPolicy : make k8s-local-test-netpol K8S_CONTEXT=%s\n' "$(K8S_CONTEXT)"; \
	printf '     - Coupler en Mode 2 AIFM-023             : make native-local-aifm PROFILE=%s\n' "$(PROFILE)"; \
	printf '     - Importer l’image worker dans containerd (Docker Desktop) :\n'; \
	printf '       docker save agentsandbox-worker:local | docker exec -i desktop-control-plane ctr --namespace k8s.io images import --digests -\n'; \
	printf '     - Désinstaller proprement                : make down-k8s-local K8S_CONTEXT=%s\n' "$(K8S_CONTEXT)"; \
	printf '================================================================================\n\n'

k8s-local-doctor: check-k8s build-cli
	@set -eu; \
	umask 077; \
	ran=0; \
	if [ -f "$(CFG_K8S)/inspect/authority.json" ] && kubectl --context "$(K8S_CONTEXT)" get namespace ai-guard-preflight >/dev/null 2>&1; then \
	  ran=1; \
	  rm -f "$(CFG_K8S)/inspect/token"; \
	  kubectl --context "$(K8S_CONTEXT)" --request-timeout=10s --namespace ai-guard-preflight \
	    create token ai-guard-inspector --duration=10m --allow-missing-template-keys=false \
	    -o jsonpath='{.status.token}' > "$(CFG_K8S)/inspect/token"; \
	  chmod 0600 "$(CFG_K8S)/inspect/token"; \
	  printf '[k8s] doctor ai-guard-preflight :\n'; \
	  "$(AIGUARD_BIN)" kubernetes doctor \
	    --authority-file "$(CFG_K8S)/inspect/authority.json" \
	    --ca-file "$(CFG_K8S)/inspect/ca.pem" \
	    --token-file "$(CFG_K8S)/inspect/token" \
	    --check-permissions; \
	fi; \
	for t in tenant-a tenant-b; do \
	  if [ -f "$(CFG_K8S)/cluster/authority-$$t.json" ] && kubectl --context "$(K8S_CONTEXT)" get namespace "ai-guard-$$t" >/dev/null 2>&1; then \
	    ran=1; \
	    rm -f "$(CFG_K8S)/cluster/token-$$t"; \
	    kubectl --context "$(K8S_CONTEXT)" --request-timeout=10s --namespace ai-guard-control \
	      create token "broker-$$t" --duration=1h --allow-missing-template-keys=false \
	      -o jsonpath='{.status.token}' > "$(CFG_K8S)/cluster/token-$$t"; \
	    chmod 0600 "$(CFG_K8S)/cluster/token-$$t"; \
	    printf '[k8s] doctor ai-guard-%s :\n' "$$t"; \
	    "$(AIGUARD_BIN)" kubernetes doctor \
	      --authority-file "$(CFG_K8S)/cluster/authority-$$t.json" \
	      --ca-file "$(CFG_K8S)/cluster/ca.pem" \
	      --token-file "$(CFG_K8S)/cluster/token-$$t" \
	      --check-permissions; \
	  fi; \
	done; \
	if [ "$$ran" -eq 0 ]; then \
	  printf '[ERREUR] Aucune autorité Kubernetes préparée sous %s — lancez d’abord `make k8s-local-inspect` ou `make k8s-local-up`.\n' "$(CFG_K8S)" >&2; \
	  exit 1; \
	fi

k8s-local-test-netpol: check-k8s
	@set -eu; \
	kbin=$$(command -v kubectl); \
	printf '[k8s] Lancement de la sonde CNI NetworkPolicy réelle (%s) via %s...\n' "$(K8S_CONTEXT)" "$$kbin"; \
	AI_GUARD_QA_KUBE_CNI=1 AI_GUARD_QA_KUBECTL="$$kbin" \
	  cargo test --locked --offline --test kubernetes_cni_live docker_desktop_tcp_network_policy \
	  -- --ignored --exact --test-threads=1 --nocapture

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
	if [ -f "$(CFG_NATIVE_GUARDPORT)/native/tenants.json" ]; then \
	  found=1; printf '[diagnose] NATIVE GUARDPORT :\n'; \
	  "$(DIAGNOSE_BIN)" --tenants-file "$(CFG_NATIVE_GUARDPORT)/native/tenants.json" || true; \
	fi; \
	if [ -f "$(CFG_NATIVE_AIFM)/native/tenants.json" ]; then \
	  found=1; printf '[diagnose] NATIVE AIFM-023 :\n'; \
	  "$(DIAGNOSE_BIN)" --tenants-file "$(CFG_NATIVE_AIFM)/native/tenants.json" || true; \
	fi; \
	if [ -f "$(CFG_BROKER_DOCKER)/native/tenants.json" ]; then \
	  found=1; printf '[diagnose] BROKER OWNED DOCKER :\n'; \
	  "$(DIAGNOSE_BIN)" --tenants-file "$(CFG_BROKER_DOCKER)/native/tenants.json" || true; \
	fi; \
	if [ -f "$(CFG_BROKER_PODMAN)/native/tenants.json" ]; then \
	  found=1; printf '[diagnose] BROKER OWNED PODMAN :\n'; \
	  "$(DIAGNOSE_BIN)" --tenants-file "$(CFG_BROKER_PODMAN)/native/tenants.json" || true; \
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
	for pair in "native:$(CFG_NATIVE_SQLITE)" "guardport:$(CFG_NATIVE_GUARDPORT)" "aifm:$(CFG_NATIVE_AIFM)" "broker-docker:$(CFG_BROKER_DOCKER)" "broker-podman:$(CFG_BROKER_PODMAN)"; do \
	  label=$${pair%%:*}; dir=$${pair##*:}; \
	  for svc in gateway dashboard broker; do \
	    pidf="$$dir/run/$$svc.pid"; \
	    if [ -f "$$pidf" ] && kill -0 "$$(cat "$$pidf")" 2>/dev/null; then \
	      printf '  [%s] %s : ACTIF (PID %s)\n' "$$label" "$$svc" "$$(cat "$$pidf")"; \
	    elif [ -d "$$dir" ] && [ "$$svc" != "broker" -o "$$label" = "broker-docker" -o "$$label" = "broker-podman" ]; then \
	      printf '  [%s] %s : arrêté\n' "$$label" "$$svc"; \
	    fi; \
	  done; \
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
	fi; \
	if command -v kubectl >/dev/null 2>&1 && [ "$$(kubectl config current-context 2>/dev/null || true)" = "$(K8S_CONTEXT)" ]; then \
	  printf '\n--- Namespaces Kubernetes ai-guard (%s) ---\n' "$(K8S_CONTEXT)"; \
	  kubectl --context "$(K8S_CONTEXT)" get namespaces -o custom-columns='NAME:.metadata.name,STATUS:.status.phase' 2>/dev/null | grep -E 'NAME|^ai-guard-' || echo '  (aucun namespace ai-guard actif)'; \
	fi

verify-audit: build-cli
	@set -eu; \
	cred=""; \
	if [ -f "$(CFG_BROKER_DOCKER)/run/gateway.pid" ] && kill -0 "$$(cat "$(CFG_BROKER_DOCKER)/run/gateway.pid")" 2>/dev/null && [ -f "$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_BROKER_PODMAN)/run/gateway.pid" ] && kill -0 "$$(cat "$(CFG_BROKER_PODMAN)/run/gateway.pid")" 2>/dev/null && [ -f "$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_NATIVE_SQLITE)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_NATIVE_AIFM)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_NATIVE_AIFM)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_BROKER_DOCKER)/native/closure/initial-operator/credential"; \
	elif [ -f "$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential" ]; then \
	  cred="$(CFG_BROKER_PODMAN)/native/closure/initial-operator/credential"; \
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

down-native-local-guardport:
	@set -eu; \
	for svc in dashboard gateway; do \
	  pidf="$(CFG_NATIVE_GUARDPORT)/run/$$svc.pid"; \
	  if [ -f "$$pidf" ]; then \
	    pid=$$(cat "$$pidf"); \
	    if kill -0 "$$pid" 2>/dev/null; then \
	      kill "$$pid" 2>/dev/null || true; \
	      printf '[down] %s GuardPort arrêté (PID %s)\n' "$$svc" "$$pid"; \
	    fi; \
	    rm -f "$$pidf"; \
	  fi; \
	done; \
	printf '[down] Données GuardPort conservées dans %s\n' "$(CFG_NATIVE_GUARDPORT)"

down-native-local-aifm:
	@set -eu; \
	for svc in dashboard gateway; do \
	  pidf="$(CFG_NATIVE_AIFM)/run/$$svc.pid"; \
	  if [ -f "$$pidf" ]; then \
	    pid=$$(cat "$$pidf"); \
	    if kill -0 "$$pid" 2>/dev/null; then \
	      kill "$$pid" 2>/dev/null || true; \
	      printf '[down] %s AIFM-023 arrêté (PID %s)\n' "$$svc" "$$pid"; \
	    fi; \
	    rm -f "$$pidf"; \
	  fi; \
	done; \
	printf '[down] Base compagnon AIFM conservée dans %s/state\n' "$(CFG_NATIVE_AIFM)"

down-broker-docker-local:
	@set -eu; \
	for svc in broker dashboard gateway; do \
	  pidf="$(CFG_BROKER_DOCKER)/run/$$svc.pid"; \
	  if [ -f "$$pidf" ]; then \
	    pid=$$(cat "$$pidf"); \
	    if [ -n "$$pid" ] && kill -0 "$$pid" 2>/dev/null; then \
	      if [ "$$svc" = "broker" ]; then kill -INT "$$pid" 2>/dev/null || true; else kill "$$pid" 2>/dev/null || true; fi; \
	      i=0; while kill -0 "$$pid" 2>/dev/null && [ "$$i" -lt 10 ]; do sleep 1; i=$$((i + 1)); done; \
	      if kill -0 "$$pid" 2>/dev/null; then \
	        kill "$$pid" 2>/dev/null || true; \
	        i=0; while kill -0 "$$pid" 2>/dev/null && [ "$$i" -lt 5 ]; do sleep 1; i=$$((i + 1)); done; \
	      fi; \
	      if kill -0 "$$pid" 2>/dev/null; then \
	        printf '[WARN] %s broker-docker (PID %s) toujours actif — fichier PID conservé\n' "$$svc" "$$pid" >&2; \
	      else \
	        printf '[down] %s broker-docker arrêté (PID %s)\n' "$$svc" "$$pid"; \
	        rm -f "$$pidf"; \
	      fi; \
	    else \
	      rm -f "$$pidf"; \
	    fi; \
	  fi; \
	done; \
	printf '[down] Base SQLite et exports conservés dans %s\n' "$(CFG_BROKER_DOCKER)"

down-broker-podman-local:
	@set -eu; \
	for svc in broker dashboard gateway; do \
	  pidf="$(CFG_BROKER_PODMAN)/run/$$svc.pid"; \
	  if [ -f "$$pidf" ]; then \
	    pid=$$(cat "$$pidf"); \
	    if [ -n "$$pid" ] && kill -0 "$$pid" 2>/dev/null; then \
	      if [ "$$svc" = "broker" ]; then kill -INT "$$pid" 2>/dev/null || true; else kill "$$pid" 2>/dev/null || true; fi; \
	      i=0; while kill -0 "$$pid" 2>/dev/null && [ "$$i" -lt 10 ]; do sleep 1; i=$$((i + 1)); done; \
	      if kill -0 "$$pid" 2>/dev/null; then \
	        kill "$$pid" 2>/dev/null || true; \
	        i=0; while kill -0 "$$pid" 2>/dev/null && [ "$$i" -lt 5 ]; do sleep 1; i=$$((i + 1)); done; \
	      fi; \
	      if kill -0 "$$pid" 2>/dev/null; then \
	        printf '[WARN] %s broker-podman (PID %s) toujours actif — fichier PID conservé\n' "$$svc" "$$pid" >&2; \
	      else \
	        printf '[down] %s broker-podman arrêté (PID %s)\n' "$$svc" "$$pid"; \
	        rm -f "$$pidf"; \
	      fi; \
	    else \
	      rm -f "$$pidf"; \
	    fi; \
	  fi; \
	done; \
	printf '[down] Base SQLite et exports conservés dans %s\n' "$(CFG_BROKER_PODMAN)"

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
	printf '[down] IA locale Docker %s arrêtée.\n' "$(STACK_LOCAL_AI)"

down-podman-local-qwen:
	@set -eu; \
	if [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then \
	  "$(PODMAN_BIN)" compose --env-file .env.exemple.local-qwen -p "$(STACK_PODMAN_LOCAL_AI)" -f deploy/local-ai/compose.yaml stop 2>/dev/null || true; \
	fi; \
	printf '[down] IA locale Podman %s arrêtée.\n' "$(STACK_PODMAN_LOCAL_AI)"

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
	printf '[down] MySQL 8.4 Docker QA (%s) arrêté.\n' "$(STACK_MYSQL)"

down-podman-local-mysql:
	@set -eu; \
	if [ -d "$(CFG_MYSQL)" ] && [ -n "$(PODMAN_BIN)" ] && [ -x "$(PODMAN_BIN)" ]; then \
	  QA_MYSQL_PRIVATE_DIR="$(CFG_MYSQL)" QA_MYSQL_PROJECT="$(STACK_PODMAN_MYSQL)" QA_MYSQL_PORT="$(MYSQL_PORT)" QA_MYSQL_IMAGE_DIGEST="0000000000000000000000000000000000000000000000000000000000000000" \
	    "$(PODMAN_BIN)" compose -p "$(STACK_PODMAN_MYSQL)" -f tests/e2e/mysql/compose.yaml --profile mysql-password --profile mysql-mtls stop 2>/dev/null || true; \
	fi; \
	printf '[down] MySQL 8.4 Podman QA (%s) arrêté.\n' "$(STACK_PODMAN_MYSQL)"

down-k8s-local: check-k8s
	@set -eu; \
	for ns in ai-guard-tenant-a ai-guard-tenant-b; do \
	  if kubectl --context "$(K8S_CONTEXT)" get namespace "$$ns" >/dev/null 2>&1; then \
	    pods=$$(kubectl --context "$(K8S_CONTEXT)" -n "$$ns" get pods -o name 2>/dev/null || true); \
	    if [ -n "$$pods" ]; then \
	      printf '[ERREUR] Des Pods subsistent dans %s (%s) — suivez la section 7 de deploy/kubernetes/docker-desktop/README.fr.md avant de désinstaller.\n' "$$ns" "$$pods" >&2; \
	      exit 1; \
	    fi; \
	  fi; \
	done; \
	pvs=$$(kubectl --context "$(K8S_CONTEXT)" get persistentvolumes -o jsonpath='{range .items[?(@.spec.storageClassName=="ai-guard-rwop")]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true); \
	if [ -n "$$pvs" ]; then \
	  printf '[ERREUR] Des PersistentVolumes ai-guard-rwop subsistent (%s) — supprimez d’abord les PVC par UID avant de retirer le driver CSI.\n' "$$pvs" >&2; \
	  exit 1; \
	fi; \
	for dir in tenant/tenant-a tenant/tenant-b control storage csi-hostpath; do \
	  kubectl --context "$(K8S_CONTEXT)" delete -k "deploy/kubernetes/docker-desktop/$$dir" --ignore-not-found=true --timeout=300s; \
	done; \
	if kubectl --context "$(K8S_CONTEXT)" get namespace ai-guard-preflight >/dev/null 2>&1; then \
	  kubectl --context "$(K8S_CONTEXT)" delete -f deploy/kubernetes/local-preflight.json --ignore-not-found=true --timeout=60s || true; \
	  kubectl --context "$(K8S_CONTEXT)" delete -f deploy/kubernetes/local-inspection.json --ignore-not-found=true --timeout=120s; \
	fi; \
	printf '[down] Recette Kubernetes locale désinstallée proprement sur "%s".\n' "$(K8S_CONTEXT)"

down-all: down-native-local-sqlite down-native-local-guardport down-native-local-aifm down-broker-docker-local down-broker-podman-local down-docker-local-sqlite down-podman-local-sqlite down-docker-local-qwen down-podman-local-qwen down-docker-local-sso down-podman-local-sso down-docker-local-mysql down-podman-local-mysql
	@printf '[down] Tous les environnements locaux ont été arrêtés proprement (pour le cluster K8s, lancez `make down-k8s-local`).\n'
