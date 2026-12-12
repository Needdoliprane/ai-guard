# Configurer ai-guard

[English](README.md) · [Français](README.fr.md) · [Projet](../../README.fr.md)

Ce manuel regroupe tous les guides de configuration, les exemples publics et les combinaisons de piles. Topologie locale, identité ai-guard, moteur de décision et authentification fournisseur IA sont des réglages indépendants. Pour l’état livré et les preuves, consulter le [bilan V1](../engineering/V1_DELIVERY.md) et l’[état d’implémentation](../engineering/CURRENT_STATE.md).

> **Tests locaux rapides :** le [Makefile](../../Makefile) racine propose des cibles prêtes à l’emploi (`make help`, `make native-local-sqlite`, `make docker-local-sqlite ALLOW_ROOTFUL=1`, `make podman-local-sqlite`, `make docker-local-sso ALLOW_ROOTFUL=1`, `make docker-local-qwen ALLOW_ROOTFUL=1`, `make docker-local-mysql-tls`, `make k8s-preflight`) qui vérifient les prérequis, compilent, démarrent une pile isolée sous `$HOME/.ai-guard-dev` et affichent les accès.

---

## Guides par parcours

### Démarrer et exécuter en local

| Guide | Ce qu’il configure |
|---|---|
| [Poste local](local/README.fr.md) | CLI Rust, Docker/Podman, services de contrôle (`init`/`build`/`up`/`down`), première session, copie/export, conservation des données et reprise. |
| [Broker local de confiance](broker/README.fr.md) | Registre privé 2, profil d’exécution Docker owned (`broker serve --enforcer-full3-new`), IPC, approbations, annulation, reprise et export vérifié. |
| [Contrôle de session](session-control/README.fr.md) | Parcours dashboard nominatif : découverte des cibles, préparation, lancement, reçus durables, Conversation v2 et arrêt contrôlé. |
| [Diagnostic opérateur](diagnostics/README.fr.md) | Rapport hors ligne en lecture seule (`ai-guard-diagnose`) : dispositions, tenants, plan de capacité, métadonnées des credentials, fournisseurs et bundles d’AC. N’ouvre aucun fichier que les fichiers inspectés désignent comme credential ; ne qualifie rien. |

### Identité, accès et supervision

| Guide | Ce qu’il configure |
|---|---|
| [Accès local nominatif](identity/README.fr.md) | Comptes humains nominatifs hors ligne, permissions explicites sur ressources et registre brokers, lectures authentifiées, export et reprise sans IdP. |
| [SSO ai-guard](sso/README.fr.md) | DEMO OIDC locale neuve (`compose.sso.yaml`, images propres, réseau d’identité inspecté, `setup prepare`), plus connexion Web/CLI OIDC d’entreprise et reprise. |
| [Fournisseur Keycloak](keycloak/README.fr.md) | Projet IdP local loopback séparé et opt-in (realm `ai-guard-demo`, 4 comptes publics de démonstration, clients PKCE S256, claims) et préparation IdP d’entreprise. |
| [Vue de supervision unifiée](supervision/README.fr.md) | Page dashboard nominative réunissant brokers, workers et ressources autorisées : visibilité, fraîcheur, recherche, corrélation et budgets de lecture. |
| [Identités workload et relais](workloads/README.fr.md) | Migrations explicites 5→6→7, credentials restreints, registre brokers, messages dirigés, budgets d’audit et maintenance. |
| [Fédération owned (contrôle & broker)](federation-control/README.fr.md) · [Publisher broker](federation-broker/README.fr.md) | Enrôlement, rotation, révocation, journaux Pending/ACK et routes de supervision `broker_supervision_owned_v2`. *Hors qualification V1.* |
| [Maintenance historique des sources humaines](human-sources-maintenance/README.fr.md) | Référence des anciens essais d’adoption. La V1 part d’une base neuve Store15/16 ([décision stockage V1](../engineering/DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1)). |

### IA et moteurs de décision

| Guide | Ce qu’il configure |
|---|---|
| [Fournisseurs IA](providers/README.fr.md) | Build d’images Codex CLI / Claude Code épinglées, `providers init/status/check`, sélection explicite client/mode et configuration Jev TypeSafe (avec limites broker V1 explicites). |
| [IA locale](local-ai/README.fr.md) · [TLS](local-ai/TLS.fr.md) | Petit modèle de décision conteneurisé épinglé (`<= 4B`, `<= 1 Go` RAM), limites mémoire/contexte, provisionnement TLS vérifié (`model-tls provision`) et changement de modèle. |

### Audit, rétention et release

| Guide | Ce qu’il configure |
|---|---|
| [Checkpoints signés de l’audit](audit-signatures/README.fr.md) | Commande hors ligne `ai-guard-audit-checkpoint` : clés Ed25519, points de contrôle signés de la chaîne tenant, ancre de confiance indépendante, détection de rollback et rotation de clé (chemins hôte). |
| [Rétention et sauvegarde d’audit](audit-retention/README.fr.md) | Commandes hors ligne `agentsandbox audit-retention` (archivage d’un préfixe clos et purge sans rompre la chaîne) et `audit-backup` sur SQLite Store15 hôte (Store16, MySQL et volume Compose non desservis). |
| [Versions, identité de build et métadonnées release](release/README.fr.md#versions-and-updates) | Identité statique version/build, manifest/verify hors ligne, reconstruction manuelle et limites de mise à jour ; aucun updater automatique. |
| [Installer depuis une release GitHub](release/install.fr.md) | `SHA256SUMS`, `BUILD-INFO`, SBOM CycloneDX, notes par plateforme, mise à jour et retour arrière. |

### Entreprise et Kubernetes

| Guide | Ce qu’il configure |
|---|---|
| [Entreprise](enterprise/README.fr.md) | Services de contrôle partagés, frontières tenant, AC privées, contrat d’inférence interne et exigences cloud. |
| [Autorité et inspection Kubernetes](kubernetes/README.fr.md) | Confiance HTTPS explicite et prévol Rust en lecture seule sur Docker Desktop ; lancement de workers Mode 1 indisponible (`execution_available=false`). |
| [Runtime Kubernetes V2](kubernetes-runtime/README.fr.md) | Mécanismes logiciels, effets produit fermés et plan de qualification sur cluster réel. |

---

## Fichiers de configuration et consommateurs

| Fichier | Lecteur et usage |
|---|---|
| `.env.exemple.local` | Option Compose `--env-file` : socle Docker ou Podman. |
| `.env.exemple.local-rules` | Socle + `deploy/docker/compose.jev-rules.example.yaml` (règles Rust déterministes, sans service modèle). |
| `.env.exemple.local-keycloak` | Socle Compose + projet Keycloak séparé. |
| [`.env.exemple.local-keycloak-sso`](../../.env.exemple.local-keycloak-sso) | Pile autonome `deploy/{docker,podman}/compose.sso.yaml` + projet Keycloak ; renseigner le réseau d’identité externe inspecté et lancer `setup prepare` une fois. |
| `.env.exemple.local-qwen` | Socle Compose + projet IA locale séparé (`Qwen2.5-0.5B`). |
| `.env.exemple.local-qwen-tls-volumes` + `volumes.env` | Modèle TLS sur volumes neufs après `model-tls provision` (passer les deux options `--env-file` ; voir [guide TLS](local-ai/TLS.fr.md)). |
| `.env.exemple.local-qwen-tls` | Alternative bind TLS explicite sur filesystem supporté ([guide TLS](local-ai/TLS.fr.md)). |
| `.env.exemple.local-keycloak-qwen` | Défauts locaux combinés pour les trois projets séparés ci-dessous. |
| `.env.exemple.providers` | Modèle d’une **nouvelle entrée fournisseur privée `0600`** importée par `providers init`. Ni Compose ni SSO. |
| `.env.exemple.entreprise` | Transport Compose du socle + override Jev optionnel (identités, tenants et inférence utilisent leurs JSON typés). |
| `<config-dir>/providers.json` | Sélection fournisseur Rust créée/inspectée via `providers init/status` (`--providers-file`). |
| JSON OIDC privé ([exemples](sso/README.fr.md#préparer-le-json-privé-du-gateway)) | Gateway `--oidc-config` (JSON versionné, sans interpolation d’environnement). |
| Fichiers privés opérateur, broker et Jev | Chemins `0600` sous parent `0700`, jamais en environnement worker (anciens jetons `runner`/`viewer` supprimés en V1). |

> **Règles :** les exemples publics ne contiennent que des valeurs publiques — copier dans un **nouveau** fichier privé avant modification et ne jamais écraser de credentials ni de base existants. Compose lit les fichiers env uniquement via `--env-file` (les variables du shell hôte peuvent surcharger l’interpolation) ; la CLI Rust ne source jamais `.env`.

---

## Combiner plusieurs piles Compose locales

Initialiser d’abord le socle (`agentsandbox`) une première fois avec `agentsandbox init` puis `agentsandbox up --initialize-new --initial-operator-name <nom> --initial-operator-organization <org>` ([guide local](local/README.fr.md)) — un `docker compose up` direct sur un volume non initialisé échoue de façon fermée.

Une fois initialisé, la pile de base peut coexister avec les projets séparés Keycloak et IA locale depuis la racine du dépôt (conserver des noms `-p` explicites pour isoler données et réseaux) :

```sh
docker compose --env-file .env.exemple.local-keycloak-qwen -p agentsandbox -f deploy/docker/compose.yaml up -d
docker compose --env-file .env.exemple.local-keycloak-qwen -p ai-guard-keycloak -f deploy/keycloak-demo/compose.yaml --profile keycloak-demo-http up --build -d
docker compose --env-file .env.exemple.local-keycloak-qwen -p ai-guard-local-ai -f deploy/local-ai/compose.yaml up --build -d
```

> Ces trois projets séparés n’activent pas automatiquement le SSO OIDC ni le raccordement au réseau d’identité Keycloak. Pour une DEMO OIDC locale complète, suivre [Préparer une DEMO locale neuve](sso/README.fr.md#préparer-une-demo-locale-neuve) (ou exécuter `make docker-local-sso ALLOW_ROOTFUL=1`).

| Service | Point d’accès loopback par défaut |
|---|---|
| Dashboard | `http://127.0.0.1:4000` |
| Gateway | `http://127.0.0.1:8787` |
| Issuer Keycloak (après réglage `/etc/hosts`) | `http://keycloak.ai-guard.test:18080/realms/ai-guard-demo` |
| Santé / base compatible OpenAI du modèle local | `http://127.0.0.1:18090/health` · `http://127.0.0.1:18090/v1` |

### Arrêt, reprise et TLS

- **Arrêter sans perte :** conserver **les mêmes `--env-file`, `-p` et `-f`** pour `stop`, `start` et `logs`. Arrêter les workers actifs via le broker avant les services de contrôle.
- **Certificats locaux :** utiliser le [générateur Rust d’AC](../demo-pki.fr.md) ; conserver les clés privées d’AC dans le contrôle de confiance et diffuser uniquement la chaîne publique aux clients. Un administrateur de realm Keycloak n’est jamais automatiquement administrateur ai-guard.
