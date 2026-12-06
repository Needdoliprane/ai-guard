# Quick start — ai-guard (V1)

Ce guide part d’un checkout Git propre et mène en quelques minutes à un plan de contrôle V1 fonctionnel (identité nominative locale, SQLite **Store15** par tenant, moteur de décision au choix, dashboard OVPT 2026), à la vérification de l’audit et à une première session confinée avec export vers une destination neuve. Aucun compte cloud ni image publique préconstruite n’est nécessaire.

> **Repères V1 :** les anciens jetons partagés `runner`/`viewer`, les formats SQLite `< 15` et les commandes directes sans broker (`agentsandbox run`, `worker-*`, `export-workspace`) ont été supprimés. Le détail des qualifications par plateforme et des limites V1 figure dans [V1_DELIVERY.md](engineering/V1_DELIVERY.md), [CURRENT_STATE.md](engineering/CURRENT_STATE.md) et [PRODUCTION_READINESS.md](engineering/PRODUCTION_READINESS.md).

---

## Option A — Parcours express via `Makefile` (recommandé pour tester)

Après un `git pull`, le [Makefile](../Makefile) vérifie les prérequis, compile les binaires et le front/les images, initialise un dossier privé `0700` sous `$HOME/.ai-guard-dev` et affiche les URLs d’accès, le chemin `0600` du jeton opérateur (jamais imprimé en clair) et les commandes de vérification/arrêt :

```sh
# 1. Lister toutes les cibles disponibles et leurs options
make help

# 2. Démarrer l’environnement natif le plus rapide (hôte local SQLite Store15 + UI + rust-rules)
make native-local-sqlite PROFILE=debug

# Ou démarrer la pile conteneurisée Docker + SQLite (omettre ALLOW_ROOTFUL=1 sur moteur rootless)
make docker-local-sqlite ALLOW_ROOTFUL=1

# 3. Vérifier l’état, la chaîne d’audit et arrêter proprement
make status
make verify-audit
make down-all
```

Autres environnements prêts à tester (macOS & Linux) :
- **Natif Mode 2 / Mode 3** : `make native-local-aifm PROFILE=debug`, `make native-local-guardport PROFILE=debug` (TLS 1.3 + mTLS)
- **Docker** : `make docker-local-sqlite-rules ALLOW_ROOTFUL=1`, `make docker-local-sqlite-jev ALLOW_ROOTFUL=1 JEV_KEY_FILE=~/.secrets/jev.key`, `make docker-local-qwen ALLOW_ROOTFUL=1`, `make docker-local-sso ALLOW_ROOTFUL=1`, `make docker-local-mysql-tls`, `make docker-local-mysql-mtls`
- **Podman rootless** : `make podman-local-sqlite`, `make podman-local-sqlite-rules`, `make podman-local-sqlite-jev JEV_KEY_FILE=~/.secrets/jev.key`, `make podman-local-qwen`, `make podman-local-sso`, `make podman-local-mysql-tls`, `make podman-local-mysql-mtls`
- **Kubernetes** : `make k8s-preflight`, `make k8s-local-inspect`, `make k8s-local-up`, `make k8s-local-doctor`, `make k8s-local-test-netpol`, `make down-k8s-local`

---

## Option B — Parcours manuel CLI étape par étape

### 1. Prérequis et compilation

| Outil | Rôle | Requis |
|---|---|---|
| Rust **1.99.1** (`rust-toolchain.toml`) | Compiler `agentsandbox`, `ai-guard-diagnose` et les outils hors ligne. | Oui |
| Docker + Compose **ou** Podman rootless + `podman compose` | Construire les images et lancer les workers confinés. | Oui (hors essai natif sans worker) |
| Node **24** + npm | Construire le bundle statique `front/dist` en mode natif (déjà inclus dans le build image). | Oui pour le dashboard natif |
| Navigateur moderne | Utiliser le dashboard OVPT 360° (la CLI fonctionne aussi sans IHM). | Recommandé |

Depuis la racine du dépôt :

```sh
rustup toolchain install 1.99.1 --profile minimal --component rustfmt --component clippy
cargo build --release --locked --bins
(cd front && npm ci && npm run build)

AIGUARD_BIN="$PWD/target/release/agentsandbox"
AIGUARD_DIAG="$PWD/target/release/ai-guard-diagnose"
AIGUARD_PRIVATE="$HOME/.ai-guard-private"
AIGUARD_CONTROL="$AIGUARD_PRIVATE/native"
"$AIGUARD_BIN" version --json
```

> Placer `$AIGUARD_PRIVATE` en mode `0700` **hors de votre projet et hors de ce dépôt Git** (`$HOME` lui-même est en `0755` et est refusé comme parent direct).

### 2. Vérifier le moteur et initialiser le contrôle

```sh
# Docker rootless (ajouter --allow-rootful-runtime sur Docker Desktop) :
"$AIGUARD_BIN" doctor --runtime docker

# Podman rootless sur Linux/FreeBSD (ou avec --runtime-endpoint unix://$HOME/.local/share/containers/podman/machine/podman.sock sur macOS) :
# "$AIGUARD_BIN" doctor --runtime podman

install -d -m 0700 "$AIGUARD_PRIVATE"
"$AIGUARD_BIN" human-sources initialize-native \
  --output-dir "$AIGUARD_CONTROL" \
  --tenant-id default \
  --initial-operator-name "Alice" \
  --initial-operator-organization "local-org"

AIGUARD_OPERATOR_CREDENTIAL="$AIGUARD_CONTROL/closure/initial-operator/credential"
"$AIGUARD_DIAG" --tenants-file "$AIGUARD_CONTROL/tenants.json" --runtime docker --json
```

> **Variante Compose :** pour laisser `agentsandbox up` initialiser la pile conteneurisée directement :
> ```sh
> "$AIGUARD_BIN" init --config-dir "$AIGUARD_PRIVATE/compose"
> "$AIGUARD_BIN" build --runtime docker --source .
> "$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_PRIVATE/compose" \
>   --initialize-new --initial-operator-name "Alice" --initial-operator-organization "local-org"
> ```
> Le jeton opérateur initial est alors écrit dans `$AIGUARD_PRIVATE/compose/native-local/credential` ([guide poste local](setup/local/README.fr.md#créer-la-configuration-de-la-pile)). Pour un stockage distant **MySQL 8.4 TLS/mTLS**, voir [le guide MySQL](../tests/e2e/mysql/README.fr.md).

### 3. Démarrer le gateway, le dashboard et choisir le moteur Jev

Dans un premier terminal (gateway sur loopback) :

```sh
"$AIGUARD_BIN" gateway \
  --listen 127.0.0.1:8787 \
  --human-source-mode owned_sources \
  --tenants-file "$AIGUARD_CONTROL/tenants.json" \
  --human-sources-manifest "$AIGUARD_CONTROL/closure/manifest.json" \
  --human-control-config-revision 1 \
  --policy "$PWD/policies/default.json" \
  --jev-backend rust-rules
```

Dans un second terminal (dashboard Rust servant `front/dist`) :

```sh
"$AIGUARD_BIN" dashboard \
  --listen 127.0.0.1:4000 \
  --upstream http://127.0.0.1:8787 \
  --front-dir "$PWD/front/dist" \
  --shared-tenants \
  --human-source-mode owned_sources
```

Pour activer le SSO OIDC Web, configurer le gateway selon le [guide SSO](setup/sso/README.fr.md#préparer-la-v1-native-avec-un-fournisseur-https-approuvé) et ajouter `--oidc-web-origin http://127.0.0.1:4000` au dashboard (ou tester la DEMO Keycloak loopback via [le guide Keycloak](setup/keycloak/README.fr.md) / `make docker-local-sso`).

Les trois moteurs de décision (`--jev-backend`) sont sélectionnables explicitement et audités, **sans bascule silencieuse** en cas de panne :

| Moteur | Fonctionnement | Limites |
|---|---|---|
| `rust-rules` | Règles déterministes Rust sans modèle (`policies/default.json` + `--jev-rules-catalog`). | Couverture sémantique bornée ; les cas inconnus ou `review` échouent fermé. |
| `local-openai` | Petit modèle local conteneurisé (`<= 4B`, `<= 1 Go` RAM, ex. `Qwen2.5-0.5B-Instruct` via [`deploy/local-ai/compose.yaml`](../deploy/local-ai/compose.yaml)). | Modèle faillible ; provenance `local_openai` explicite ; limite mémoire conteneur appliquée. |
| `typesafe` | Jev réel sur `POST https://api.typesafe.ai/v1/systemone` (`--jev-model jev-latest`, `--jev-key-file` privé `0600`). | Conserve le modèle réellement servi ; aucune clé Jev n’entre dans un worker. |

Guides dédiés : [IA locale](setup/local-ai/README.fr.md) · [Moteurs de décision](setup/providers/README.fr.md#choisir-le-moteur-de-décision) · [API Jev](api.md#adaptateur-jev-réel-optionnel).

### 4. Ouvrir le dashboard OVPT 2026

Ouvrir **[http://127.0.0.1:4000](http://127.0.0.1:4000)** et s’authentifier avec le jeton privé `0600` (`$AIGUARD_OPERATOR_CREDENTIAL`) ou par SSO OIDC.

Le dashboard adapte automatiquement sa navigation (et sa palette `⌘K`) aux opérations autorisées côté Rust :
- **Vue 360° / Mon espace :** grille KPI, répartition par statut, fraîcheur, périmètre actif et points d’attention réels.
- **Supervision & Sessions :** flotte workers/brokers, découverte des cibles autorisées, lancement nominatif, **Conversation v2** par époque et arrêt **STOP**.
- **Journal & Ressources :** flux SSE temps réel avec reçu durable, **Tendances** UTC (`1h / 6h / 24h / 7j`), gestion explicite 503/403, métadonnées/contenu et export borné.
- **Administration :** Workers, Brokers, Utilisateurs & Appartenances, Quotas & Usage (`billable=false`), Partages délégués et **Configuration** avec vérification à la demande **Intégrité de l’audit** (`GET /api/v1/human/admin/integrity`).

> **Périmètre UI V1 :** les écrans `egress_*` et le sidecar egress runtime ne sont pas inclus dans ce build (`NotInThisBuild`). Le registre de politiques egress est administrable par API (`/api/v1/egress/policies/*`).

### 5. Vérifier l’audit, signer des checkpoints et exécuter une session

**Vérifier la chaîne SQLite Store15 via le gateway :**

```sh
"$AIGUARD_BIN" verify-audit \
  --gateway http://127.0.0.1:8787 \
  --credential-file "$AIGUARD_OPERATOR_CREDENTIAL"
```

Pour comparer la base locale (`$AIGUARD_CONTROL/events.sqlite`) à des points de contrôle signés Ed25519 et à une ancre de confiance externe ([guide des signatures](setup/audit-signatures/README.fr.md)) :

```sh
"$AIGUARD_BIN" verify-audit \
  --gateway http://127.0.0.1:8787 \
  --credential-file "$AIGUARD_OPERATOR_CREDENTIAL" \
  --checkpoint-dir "$AIGUARD_CHECKPOINTS" \
  --anchor "$AIGUARD_ANCHOR" \
  --data "$AIGUARD_CONTROL/events.sqlite"
```

**Cycle complet d’une session confinée :**
1. Enrôler un broker owned (`agentsandbox human-sources broker-identity enroll` + `broker serve --enforcer-full3-new`) — voir [guide broker](setup/broker/README.fr.md) et [contrôle de session](setup/session-control/README.fr.md).
2. Préparer et lancer la cible nominativement : décision auditée par le gateway, copie filtrée dans un volume isolé (`.git`, dépendances et `.env` exclus ; original intact), worker confiné (`1000:1000`, `readonly`, capacités supprimées, `network=none`).
3. Exporter les changements via `agentsandbox broker export` vers une destination **neuve** hors du projet original, vérifiée par empreintes.

**Rejouer le parcours natif automatisé :**

```sh
# Décision rust-rules, sauvegarde et redémarrage à froid (hors ligne) :
cargo test --locked --offline --test v1_native_e2e owned_native_rust_rules_decision_backup_and_cold_restart_e2e -- --exact --nocapture
```

La recette moteur réelle (`owned_native_real_engine_execution_and_audit_e2e`) et les autres scénarios figurent dans [le guide de recette E2E](../tests/e2e/README.md).

---

## 6. Préparer Codex CLI ou Claude Code (et limites V1)

> **Périmètre actuel (lot du 6 décembre 2026) :** les profils broker `owned_execution` admettent désormais le mode **`batch`** pour Codex CLI et Claude Code via `managed_clients: true` + `providers_file` + `policy_profile: "observe"` + `network: "none"` + egress médié P1/G05 (`broker_proxy_v1` + `egress_resolver`), prêts à lancer en une commande via `make broker-docker-local ALLOW_ROOTFUL=1` ou `make broker-podman-local` (puis `make broker-allow-session-egress SESSION_ID=<uuid> ALLOW=api.openai.com:443`). `network: bridge`, `manual_credential_file`, `relay` et `conversation + egress` demeurent refusés fail-closed ; les abonnements OAuth interactifs et l’inférence interne administrée restent ouverts. Les essais E2E automatisés (`gpt-6-luna`, `claude-haiku-5-5`) figurent dans [tests/owned_broker_egress_providers_e2e.rs](../tests/owned_broker_egress_providers_e2e.rs) et [tests/e2e/README.md](../tests/e2e/README.md).

```sh
# Construire l’image worker avec versions exactes épinglées (aucun latest) :
"$AIGUARD_BIN" build --runtime docker --codex-version 0.165.0 --claude-code-version 2.1.140

# Valider un fichier .env privé (0600, hors projet et hors Git) contenant OPENAI_API_KEY / ANTHROPIC_API_KEY :
"$AIGUARD_BIN" providers init --config-dir "$AIGUARD_CONTROL" --env-file "$AIGUARD_PRIVATE/providers.env"
"$AIGUARD_BIN" providers status --config-dir "$AIGUARD_CONTROL" --json
"$AIGUARD_BIN" providers check --config-dir "$AIGUARD_CONTROL" --client claude-code --auth-mode api-key --model claude-haiku-5-5
```

- Un abonnement demandé ne bascule jamais silencieusement vers une clé API facturée ; aucun cache OAuth ou keychain hôte n’est extrait automatiquement.
- Pour Claude Code, spécifier explicitement `claude-haiku-5-5` (pas d’alias `haiku`).
- Seul le credential minimal du mode retenu passe au worker via le handoff privé (`AI_GUARD_PROVIDER_BOOTSTRAP`), jamais le `.env` complet ni `argv`. Détails : [guide fournisseurs](setup/providers/README.fr.md).

---

## Aller plus loin

- [Index du manuel de configuration](setup/README.fr.md) · [Exploitation, sauvegarde et reprise](operations.md)
- [Architecture](architecture.md) · [Sécurité](security.md) · [Contrat API](api.md) · [Direction UI](ui.md)
- [Entreprise](setup/enterprise/README.fr.md) · [Kubernetes](setup/kubernetes/README.fr.md) · [Release / SBOM](setup/release/README.fr.md)
- [Stratégie de tests](engineering/TEST_STRATEGY.md) · [Gates G01–G12](engineering/PRODUCTION_READINESS.md)
