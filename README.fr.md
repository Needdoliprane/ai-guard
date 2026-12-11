# ai-guard

[English](README.md) · [Français](README.fr.md)

**Plan de contrôle open source, local first, pour exécuter des commandes et agents supervisés dans des copies de projet isolées** — avec autorisation par politique, audit durable par tenant, dashboard unifié OVPT, examen des changements et export vérifié vers une destination neuve.

Développé en **Rust** (gateway, broker, CLI, serveur dashboard) avec une interface **React 19 + TypeScript + Tailwind CSS v4** compilée hors ligne (dépendances runtime 100 % permissives MIT/ISC/BSD/0BSD empaquetées via Vite, zéro CDN externe). Aucun compte cloud ni image publique préconstruite n’est requis : tout se compile et s’exécute depuis les sources.

```mermaid
flowchart LR
    U["Opérateur<br/>Jeton local ou SSO OIDC"] --> D["Dashboard Rust<br/>UI OVPT · :4000"]
    D -->|"Requêtes authentifiées /api/v1/human/*"| G["Gateway Rust<br/>Politique, RBAC & Audit · :8787"]
    G --> DB[("Store15/16 par tenant<br/>SQLite ou MySQL TLS/mTLS")]
    G -. "Moteur de décision optionnel" .-> J["rust-rules · local-openai · Jev TypeSafe"]
    B["Broker Rust de confiance<br/>Supervision Full3"] -->|"Admission & audit"| G
    B -->|"Copie filtrée · network=none"| W["Worker confiné<br/>Docker / Podman"]
    W -->|"Export vérifié"| E["Destination neuve<br/>Projet original intact"]
```

---

## Démarrage rapide (`Makefile`)

Après un `git pull`, lancer `make help` pour afficher toutes les cibles prêtes à tester. Chaque cible vérifie les prérequis, compile les binaires Rust et le front/les images, initialise un dossier privé `0700` sous `$HOME/.ai-guard-dev`, démarre la pile, puis affiche les URLs d’accès, les chemins `0600` des jetons (jamais affichés en clair), les commandes de vérification et la commande d’arrêt propre.

| Besoin | Commande |
|---|---|
| Lister toutes les cibles, options et exemples | `make help` |
| Démarrage le plus rapide (Mode 1 hôte natif SQLite + UI + `rust-rules`) | `make native-local-sqlite PROFILE=debug` |
| Mode 2 AIFM-023 (`/api/v1/installations/*` + UI) / Mode 3 GuardPort v1/v1.1 + mTLS | `make native-local-aifm PROFILE=debug` · `make native-local-guardport PROFILE=debug` |
| Broker owned + Codex/Claude API gérés + egress médié P1/G05 (`network=none`) | `make broker-docker-local ALLOW_ROOTFUL=1` · `make broker-podman-local` · `make broker-allow-session-egress SESSION_ID=<uuid> ALLOW=api.openai.com:443` |
| Full local Docker / Podman rootless + SQLite | `make docker-local-sqlite ALLOW_ROOTFUL=1` · `make podman-local-sqlite` |
| Docker / Podman + `rust-rules` (0 clé API, 0 egress) | `make docker-local-sqlite-rules ALLOW_ROOTFUL=1` · `make podman-local-sqlite-rules` |
| Docker / Podman + Jev TypeSafe réel (`jev-latest`) | `make docker-local-sqlite-jev ALLOW_ROOTFUL=1 JEV_KEY_FILE=~/.secrets/jev.key` · `make podman-local-sqlite-jev JEV_KEY_FILE=...` |
| Petit modèle local conteneurisé (Qwen2.5-0.5B, `<= 1 Go` RAM) | `make docker-local-qwen ALLOW_ROOTFUL=1` · `make podman-local-qwen` |
| Découverte SSO OIDC Keycloak DEMO sur loopback (Docker / Podman) | `make docker-local-sso ALLOW_ROOTFUL=1` · `make podman-local-sso` |
| Stockage MySQL 8.4 durci (TLSv1.3 / mTLS X.509 — Docker / Podman) | `make docker-local-mysql-tls` · `make docker-local-mysql-mtls` · `make podman-local-mysql-tls` · `make podman-local-mysql-mtls` |
| Kubernetes : prévol, inspection, recette multi-tenant et test CNI NetPol | `make k8s-preflight` · `make k8s-local-inspect` · `make k8s-local-up` · `make k8s-local-doctor` · `make k8s-local-test-netpol` |
| État des piles actives, vérification de l’audit ou arrêt propre | `make status` · `make verify-audit` · `make down-all` · `make down-k8s-local` |

> Besoin d’un pas-à-pas complet en français ? Consulter le **[Quick Start V1](docs/quickstart.md)**.

---

## Ce que livre la V1 — et limites explicites

La qualification pour la production reste ouverte ; voir le [bilan de livraison V1](docs/engineering/V1_DELIVERY.md), l’[état d’implémentation](docs/engineering/CURRENT_STATE.md), le [registre de validation](docs/engineering/VALIDATION.md) et les [gates G01–G12](docs/engineering/PRODUCTION_READINESS.md).

| Axe | Livré en V1 | Limites explicites V1 (non revendiquées) |
|---|---|---|
| **Identité & RBAC** | Comptes locaux nominatifs (`initialize-native`, `up --initialize-new`) et SSO OIDC public Authorization Code + PKCE S256 (DEMO Keycloak 4 comptes, Keycloak mutualisé `ovtp-ops`, contrat Entra ID/OIDC), pris en charge sur tenants SQLite owned et MySQL owned. Autorisations appliquées côté Rust ; anciens jetons partagés `runner`/`viewer` supprimés. | `refresh` CLI refusé en `owned_sources` ; qualification d’un IdP d’entreprise tiers ouverte. |
| **Stockage & Audit** | Audit chaîné SQLite **Store15 / Store16** par tenant, `verify-audit`, vérification à la demande dans l’UI (`GET /api/v1/human/admin/integrity`), checkpoints signés Ed25519 hors ligne, sauvegarde vérifiée, rétention SQLite hors ligne et stockage MySQL 8.4 TLS/mTLS owned (formats 14/15 avec OIDC et ledger de sessions Kubernetes V2 event-sourcé sur `ai_guard_audit_event`). | Le stockage MySQL owned est sans CLI de sauvegarde/rétention hors ligne et conserve `owned_mysql_maintenance_unavailable` pour les commandes de maintenance propres à SQLite. |
| **Broker, Workers & Export** | Broker Rust de confiance (`broker serve --enforcer-full3-new`), copie filtrée du workspace (`.env` et fichiers de contrôle exclus), `--pull=never`, racine en lecture seule, capacités supprimées, `network=none` par défaut, export vérifié vers une destination **neuve** uniquement, Conversation v2, 100 réservations durables (`G10`). | Les commandes directes sans broker (`agentsandbox run`, `worker-*`, `export-workspace`) ont été retirées. La matrice `SIGKILL` physique du broker et la fédération multi-brokers sont hors V1. |
| **Décision & IA** | Trois moteurs sélectionnables explicitement sans bascule silencieuse : `rust-rules` (déterministe), `local-openai` (conteneurisé `<= 4B`, `<= 1 Go` RAM) et `typesafe` (Jev TypeSafe réel). Build d’images Codex/Claude épinglées, `providers init/status/check` et exécution `batch` sur broker `owned_execution` (`managed_clients` + `providers_file` + `network=none` + `broker_proxy_v1`) qualifiée E2E pour Codex API (`gpt-6-luna`) et Claude Code API (`claude-haiku-5-5`) sur Docker et Podman rootless (`make broker-docker-local` / `make broker-podman-local`). | Les abonnements OAuth interactifs (joués par le mainteneur), le mode `conversation` (`SendSessionMessage`) + egress médié, `network: bridge`, `manual_credential_file`, `relay` et l’inférence interne administrée restent fermés/ouverts (`G07`). |
| **Dashboard unifié & Egress** | Un seul dashboard OVPT Rust + React 19 / Tailwind CSS v4 / Radix UI / Recharts / Lucide (compilé hors ligne via Vite, dépendances runtime 100 % permissives MIT/ISC/BSD/0BSD, zéro CDN, CSP stricte sans `'unsafe-inline'`) avec vues RBAC (Vue 360°, Supervision, Sessions, Approbations, Journal + Tendances UTC, Workers, Brokers, Utilisateurs, Quotas, Partages, Politiques Egress, Configuration + Intégrité d’audit), palette `⌘K`, thèmes Clair/Sombre, SSE temps réel, et médiation egress `batch` P1/G05 (`broker_proxy_v1` + `egress_resolver` + politiques E1 via API, UI et `agentsandbox broker allow-egress`). | CONNECT reste un transport TCP opaque, et le capteur noyau indépendant des tentatives directes (`direct_attempts_unobserved`) ainsi que l’egress Kubernetes restent ouverts (`G05`). |
| **Kubernetes** | Confiance HTTPS explicite, `kubernetes doctor --check-permissions`, CLI workers Mode 1 (`--runtime kubernetes`, `kubernetes session {run,export,stop,reconcile,status}`, `execution_available: true` uniquement lorsque les prérequis cluster fail-closed passent), 100 slots streaming concurrents (configurable `1..=256`, contre-pression STDIN découplée), superviseur v3 PTY POSIX + `ResizeV3` + `lost+found` racine (`AT_SYMLINK_NOFOLLOW`), contrôleur Warm-Pool Mode 2 (`kubernetes warm-pool-controller`) et qualification Pod réelle sur Docker Desktop K8s (`ReadWriteOncePod`, PSS `restricted`, sondes négatives NetworkPolicy, survie pod-kill PVC). | Le patch déclaratif d’extension Talos `siderolabs/gvisor` (`runsc`) pour Homelab DEV/QA (`deploy/kubernetes/homelab/talos-gvisor-patch/`) attend l’accord explicite du mainteneur avant application sur les nœuds (`warm-pool-controller --check-only` échoue en fail-closed jusque-là). |
| **Mode 2 AIFM-023 (opt-in)** | Activé explicitement via `--aifm-config <path>` : plan de contrôle machine par installation pour des Jobs Kubernetes `batch/v1` durcis ([FR](docs/aifm-integration.fr.md) · [EN](docs/aifm-integration.md)). | Désactivé par défaut (`404` opaque uniforme sans en-tête `Allow`) ; strictement séparé des routes humaines. |
| **Mode 3 Unleash GuardPort v1/v1.1 (opt-in)** | Activé explicitement via `--guard-v1-config <path>` (avec TLS/mTLS natif optionnel `--tls-cert`/`--tls-key`/`--mtls-ca-cert`) : façade machine GuardPort ([FR](docs/unleash-guard-v1.fr.md) · [EN](docs/unleash-guard-v1.md)). | Désactivé par défaut (`404` opaque uniforme sans en-tête `Allow`) ; strictement séparé des routes humaines et Mode 2. |

---

## Parcours CLI manuel

Prérequis : Git, la toolchain Rust épinglée dans [rust-toolchain.toml](rust-toolchain.toml) et un moteur Docker ou Podman rootless démarré avec Compose. Le mode rootless est exigé par défaut ; ajouter `--allow-rootful-runtime` à `doctor`, `build` et `up` sur Docker Desktop.

### 1. Compiler et préparer la configuration privée

Placer `$AIGUARD_CONFIG` hors du projet à inspecter et hors de ce checkout Git.

```sh
cargo build --release --locked
AIGUARD_BIN="$PWD/target/release/agentsandbox"
AIGUARD_DIAGNOSE="$PWD/target/release/ai-guard-diagnose"
AIGUARD_CONFIG="$HOME/.ai-guard"

"$AIGUARD_BIN" init --config-dir "$AIGUARD_CONFIG"
"$AIGUARD_BIN" doctor --runtime docker
"$AIGUARD_BIN" build --runtime docker --source .
```

### 2. Diagnostiquer avant le lancement

```sh
"$AIGUARD_DIAGNOSE" --config-dir "$AIGUARD_CONFIG"
```

Le [diagnostic opérateur](docs/setup/diagnostics/README.fr.md) fonctionne en lecture seule et hors ligne par défaut : il ne lance rien, décrit par leurs métadonnées les fichiers que les fichiers inspectés désignent comme credential, signale tout fichier ouvert avant identification de son rôle et indique ce qui n’a pas été vérifié (ajouter `--json` pour la sortie structurée).

### 3. Initialiser, démarrer et ouvrir le dashboard

Le premier démarrage sur un volume vide exige `--initialize-new` avec l’opérateur nominatif initial :

```sh
# Premier démarrage (crée Store15 et le credential privé dans $AIGUARD_CONFIG/native-local/credential) :
"$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_CONFIG" \
  --initialize-new --initial-operator-name "Alice" --initial-operator-organization "local-org"

# Redémarrages suivants :
"$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_CONFIG"
"$AIGUARD_BIN" healthcheck --url http://127.0.0.1:8787/healthz --url http://127.0.0.1:4000/healthz
```

Ouvrir **`http://127.0.0.1:4000`** et se connecter avec le credential `0600` écrit dans `$AIGUARD_CONFIG/native-local/credential` (ou via SSO OIDC si configuré). Pour lancer une seconde pile parallèle, utiliser des options `--stack-name`, `--gateway-port`, `--dashboard-port` et `--config-dir` distinctes ([lancer une seconde pile](docs/setup/local/README.fr.md#named-stack) · [consulter une pile CLI](docs/setup/local/README.fr.md#cli-up-stack) · [procédure de source préparée](docs/setup/local/README.fr.md#prepared-source)).

### 4. Exécuter, vérifier l’audit et exporter

- **Enrôler un broker et lancer une session :** suivre le [guide de contrôle de session](docs/setup/session-control/README.fr.md) et le [guide du broker de confiance](docs/setup/broker/README.fr.md#configurer-un-profil-dexécution-owned) (`broker serve --enforcer-full3-new <role>`).
- **Vérifier la chaîne d’audit :** lancer `agentsandbox verify-audit --gateway http://127.0.0.1:8787 --credential-file "$AIGUARD_CONFIG/native-local/credential"` ([procédure](docs/setup/local/README.fr.md#vérifier-laudit-avec-un-credential-opérateur-nominatif)) ou signer/ancrer des checkpoints hors ligne ([checkpoints signés](docs/setup/audit-signatures/README.fr.md)).
- **Exporter les changements sans risque :** utiliser `agentsandbox broker export` vers un répertoire **neuf** hors du projet original ; les bits d’exécution sont retirés et le projet original n’est jamais réécrit ([examiner et exporter](docs/setup/local/README.fr.md#examiner-et-exporter-les-changements)).
- **Réconcilier ou arrêter proprement :** utiliser `agentsandbox broker status` / `broker cancel` et `agentsandbox down` sans supprimer de volumes ([réconcilier](docs/setup/local/README.fr.md#réconcilier-le-worker-enregistré) · [arrêter et redémarrer](docs/setup/local/README.fr.md#arrêter-conserver-les-données-et-redémarrer)).

> **Règles de sécurité essentielles :** les exemples ne contiennent que des valeurs publiques — les copier dans un nouveau fichier privé `0600` sous un dossier `0700` avant modification. Compose lit les fichiers env uniquement via `--env-file` ; la CLI Rust ne source jamais `.env`. Aucun secret dans `argv`, Git, captures d’écran ou workspace exporté. Les relevés d’allocation restent `billable=false`, et un avis modèle ne lève jamais un refus obligatoire de politique, d’audit ou de runtime.

---

## Carte de la documentation

Consulter l’[index complet du manuel](docs/setup/README.fr.md) pour la table des consommateurs de fichiers et les combinaisons de piles.

| Thème | Guides |
|---|---|
| **Démarrer & Exécuter** | [Quick Start V1](docs/quickstart.md) · [Poste local](docs/setup/local/README.fr.md) · [Broker de confiance](docs/setup/broker/README.fr.md) · [Contrôle de session](docs/setup/session-control/README.fr.md) · [Diagnostic opérateur](docs/setup/diagnostics/README.fr.md) |
| **Identité & Accès** | [Identité locale](docs/setup/identity/README.fr.md) · [Configuration SSO](docs/setup/sso/README.fr.md) · [DEMO Keycloak](docs/setup/keycloak/README.fr.md) · [Supervision unifiée](docs/setup/supervision/README.fr.md) · [Contrat d’identité](docs/sso.md) |
| **IA & Décision** | [Fournisseurs IA (Codex / Claude)](docs/setup/providers/README.fr.md) · [IA locale (Qwen)](docs/setup/local-ai/README.fr.md) · [TLS IA locale](docs/setup/local-ai/TLS.fr.md) |
| **Audit, Entreprise & K8s** | [Checkpoints signés](docs/setup/audit-signatures/README.fr.md) · [Rétention d’audit](docs/setup/audit-retention/README.fr.md) · [Entreprise](docs/setup/enterprise/README.fr.md) · [Kubernetes](docs/setup/kubernetes/README.fr.md) · [Runtime Kubernetes V2](docs/setup/kubernetes-runtime/README.fr.md) · [Mode 2 AIFM-023](docs/aifm-integration.fr.md) · [Mode 3 GuardPort v1](docs/unleash-guard-v1.fr.md) |
| **Référence & Release** | [Architecture](docs/architecture.md) · [Sécurité](docs/security.md) · [API](docs/api.md) · [Exploitation](docs/operations.md) · [Direction UI](docs/ui.md) · [Métadonnées release](docs/setup/release/README.fr.md) · [Installer depuis une release GitHub](docs/setup/release/install.fr.md) · [Recettes E2E](tests/e2e/README.md) |

---

## Contribuer & sécurité

- **Contribuer :** le code applicatif hors `front/` est en Rust. Lire [CONTRIBUTING.fr.md](CONTRIBUTING.fr.md) et [AGENTS.md](AGENTS.md). Tout changement de comportement met à jour les guides EN/FR et les exemples ensemble.
- **Sécurité :** signaler toute vulnérabilité en privé via GitHub Security Advisories — voir [SECURITY.fr.md](SECURITY.fr.md) ([EN](SECURITY.md)).
- **Licence :** [Apache-2.0](LICENSE).
