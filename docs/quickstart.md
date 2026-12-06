# Quick start — ai-guard (V1 native)

Ce parcours part d'un checkout existant et mène à une installation native V1 (sources owned, identité nominative locale, base SQLite Store15 par client, moteur de décision configurable), une première session confinée et un export vérifié vers une destination neuve. Le fonctionnement local n'exige aucun compte cloud. Les premières sessions gardent le réseau coupé (`--network none`).

Lire l'[état courant](engineering/CURRENT_STATE.md), le [registre de validation](engineering/VALIDATION.md) et les [gates G01–G12](engineering/PRODUCTION_READINESS.md) pour connaître le périmètre qualifié par plateforme et runtime.

- **Zéro chemin Legacy :** les anciens credentials techniques partagés `runner`/`viewer` (`secrets/runner`, `secrets/viewer`), les bases SQLite antérieures au format 15 et les anciens fichiers `--tenants-file` contenant des clés `runner`/`viewer` (ou le mode `legacy`) ont été supprimés en V1.
- **Identité nominative et SSO facultatif :** le mode local nominatif fonctionne hors ligne et partage le même contrat d'autorisation et d'audit que le SSO OIDC (Keycloak, Entra ID ou autre fournisseur OIDC PKCE S256 sur SQLite ; OIDC n'est pas ouvert sur MySQL en V1). Voir le [guide identité locale](setup/identity/README.fr.md), le [guide SSO](setup/sso/README.fr.md) et le [profil Keycloak de démonstration](setup/keycloak/README.fr.md).
- **Environ cinq minutes (essai rapide) :** le démarrage à chaud après construction des images vise quelques minutes pour le plan de contrôle et le dashboard OVPT tout en conservant le confinement et l'audit ; distinguer le temps initial de construction des images/binaires du temps de démarrage à chaud. **Périmètre V1 :** l'exécution brokered de Codex CLI / Claude Code sur les profils `owned_execution` reste hors V1 (voir la section 6 ci-dessous).
- **Images et déploiement sans Internet :** le client construit et distribue ses propres images depuis les Dockerfiles du dépôt ; aucune image publique préconstruite n'est obligatoire.

- **Raccourci `Makefile` (post `git pull`) :** le [Makefile](../Makefile) à la racine regroupe des cibles prêtes à tester qui vérifient les prérequis, compilent les binaires/images et affichent les accès, fichiers privés `0600` à lire et commandes d'arrêt (`make help`, `make native-local-sqlite`, `make docker-local-sqlite ALLOW_ROOTFUL=1`, `make podman-local-sqlite`, `make docker-local-sso ALLOW_ROOTFUL=1`, `make docker-local-qwen ALLOW_ROOTFUL=1`, `make docker-local-mysql-tls`, `make k8s-preflight`).

## 1. Préparer les outils et compiler la V1

| Outil | Utilité | Nécessaire sur l'hôte |
|---|---|---|
| Rust **1.99.1**, Cargo et rustup | Compiler les binaires Rust du contrôle de confiance (`rust-toolchain.toml`). | Oui. |
| Docker + plugin Compose **ou** Podman rootless + `podman compose` | Construire les images de contrôle/worker et exécuter les workers confinés. | Oui, avec un moteur démarré. |
| Navigateur | Consulter le dashboard unifié 360°. | Pour l'IHM ; la CLI fonctionne aussi sans elle. |
| Node **24** et npm | Développer ou tester `front/` localement (déjà inclus dans le build Docker/Podman). | Oui pour construire les fichiers statiques du dashboard natif. La construction de l'image de contrôle fournit aussi ces fichiers. |
| Codex CLI / Claude Code | Exécuter un agent IA dans un worker avec une version explicitement épinglée. | Facultatif ; aucune clé ou cache hôte n'est repris automatiquement. |

Depuis la racine du dépôt :

```sh
rustup toolchain install 1.99.1 --profile minimal --component rustfmt --component clippy
cargo build --release --locked --bins
(cd front && npm ci && npm run build)
AIGUARD_BIN="$PWD/target/release/agentsandbox"
AIGUARD_DIAG="$PWD/target/release/ai-guard-diagnose"
AIGUARD_PRIVATE="$HOME/.ai-guard-private"
AIGUARD_CONTROL="$AIGUARD_PRIVATE/native"
AIGUARD_PROJECT="/chemin/absolu/vers/votre-projet"
"$AIGUARD_BIN" version --json
```

Choisir un répertoire parent privé existant (`0700`, appartenant au compte courant) **extérieur au projet et au checkout Git** : `$HOME` lui-même a généralement le mode `0755` et est refusé comme parent direct par l'initialiseur natif.

## 2. Diagnostiquer les prérequis et initialiser l'installation native

Pour interroger un moteur Podman rootless natif sur Linux ou FreeBSD, exécuter `"$AIGUARD_BIN" doctor --runtime podman`. Sur macOS, sélectionner le socket Unix de la machine Podman déjà démarrée (adapter le chemin ci-dessous si son socket se trouve ailleurs) :

```sh
PODMAN_SOCKET="$HOME/.local/share/containers/podman/machine/podman.sock"
"$AIGUARD_BIN" doctor --runtime podman --runtime-endpoint "unix://$PODMAN_SOCKET"
```

Sur Docker Desktop rootful, l'option `--allow-rootful-runtime` de `doctor` indique l'acceptation explicite de ce profil.

Créer d'abord le répertoire parent privé en mode `0700`, puis initialiser l'installation native dans un sous-répertoire neuf (base SQLite Store15 dédiée au tenant, espace de noms durable et compte opérateur local nominatif initial ; les identités broker owned sont enrôlées séparément via `agentsandbox human-sources broker-identity enroll`) :

```sh
install -d -m 0700 "$AIGUARD_PRIVATE"
"$AIGUARD_BIN" human-sources initialize-native \
  --output-dir "$AIGUARD_CONTROL" \
  --tenant-id default \
  --initial-operator-name "Alice" \
  --initial-operator-organization "local-org"
```

> **Alternative conteneurisée (Compose) :** pour lancer directement la pile gateway + dashboard dans Docker/Podman avec initialisation native intégrée sur le projet par défaut `agentsandbox`, utiliser :
> ```sh
> "$AIGUARD_BIN" init --config-dir "$AIGUARD_PRIVATE/compose"
> "$AIGUARD_BIN" build --runtime docker --source .
> "$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_PRIVATE/compose" \
>   --initialize-new --initial-operator-name "Alice" --initial-operator-organization "local-org"
> ```
> Le credential opérateur initial est écrit dans `$AIGUARD_PRIVATE/compose/native-local/credential`. Voir le [guide poste local](setup/local/README.fr.md#créer-la-configuration-de-la-pile).

La sortie JSON indique le chemin privé dans `initial_operator.credential_file`. Affecter ce chemin à la variable des commandes suivantes. Pour cette arborescence native, `AIGUARD_OPERATOR_CREDENTIAL="$AIGUARD_CONTROL/closure/initial-operator/credential"`.

Diagnostiquer ensuite le registre créé et le programme du moteur sans lancer de worker :

```sh
"$AIGUARD_DIAG" --tenants-file "$AIGUARD_CONTROL/tenants.json" --runtime docker --json
```

Pour Podman, choisir `--runtime podman`. Ce diagnostic passif inspecte le programme du moteur ; l'état du daemon reste inconnu.

Pour un stockage distant **MySQL 8.4 (TLS ou mTLS)** à la place de SQLite local, voir le [guide MySQL](../tests/e2e/mysql/README.fr.md) et le [contrat de stockage](engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant).

## 3. Démarrer le contrôle (gateway, dashboard et moteur de décision)

Démarrer le gateway en mode natif owned (`--human-source-mode owned_sources`) et le dashboard Rust compilé sur loopback :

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

Dans un second terminal (ou via Compose `deploy/docker/compose.yaml` / `deploy/podman/compose.yaml`), démarrer le dashboard :

```sh
"$AIGUARD_BIN" dashboard \
  --listen 127.0.0.1:4000 \
  --upstream http://127.0.0.1:8787 \
  --front-dir "$PWD/front/dist" \
  --shared-tenants \
  --human-source-mode owned_sources
```

Pour activer la connexion Web SSO, configurer le gateway selon le [guide SSO](setup/sso/README.fr.md#préparer-la-v1-native-avec-un-fournisseur-https-approuvé) et ajouter à la commande dashboard `--oidc-web-origin http://127.0.0.1:4000` si cette URL correspond exactement à l'origine Web configurée.

### Choisir le moteur de décision Jev

Les trois moteurs sont explicitement sélectionnables et audités (sans basculement silencieux en cas de panne) :

| Moteur (`--jev-backend`) | Contrat | Limites |
|---|---|---|
| `rust-rules` | Règles déterministes Rust sans modèle (`policies/default.json` + `--jev-rules-catalog`). | Couverture sémantique déterministe bornée ; les cas inconnus ou `review` échouent fermé. |
| `local-openai` | Petit modèle local conteneurisé (`<= 4B`, `<= 1 Gio` RAM, ex. `Qwen2.5-0.5B-Instruct` via [`deploy/local-ai/compose.yaml`](../deploy/local-ai/compose.yaml)). | Modèle local faillible ; provenance `local_openai` explicite ; limite mémoire appliquée au conteneur. |
| `typesafe` | Jev réel sur `POST https://api.typesafe.ai/v1/systemone` (`--jev-model jev-latest`, `--jev-key-file` privé `0600`). | Conserve le modèle effectivement retourné ; aucune clé Jev n'entre jamais dans un worker. |

Voir les guides dédiés : [Modèle local Jev-like](setup/local-ai/README.fr.md) et [Moteurs de décision et Jev TypeSafe](setup/providers/README.fr.md#choisir-le-moteur-de-décision) ([contrat API](api.md#adaptateur-jev-réel-optionnel)).

## 4. Ouvrir le dashboard unifié 360°

Ouvrir **[http://127.0.0.1:4000](http://127.0.0.1:4000)** et s'authentifier avec :
- le jeton nominatif local créé lors de `initialize-native` (conservé en mode `0600`, jamais saisi dans une URL ni dans un log), **ou**
- le SSO OIDC si configuré (voir [guide SSO](setup/sso/README.fr.md) ou le [profil Keycloak de découverte](setup/keycloak/README.fr.md) avec ses quatre comptes publics de démonstration opt-in).

Le dashboard unifié OVPT regroupe, selon le catalogue `operations` vérifié côté Rust pour le contexte authentifié :
- **Vue 360° / Mon espace** (bandeau KPI, état des sources, fraîcheur, périmètre, points d'attention et compteurs réels),
- **Supervision** (vue combinée flotte workers, brokers et ressources autorisées),
- **Sessions** (découverte des cibles autorisées, préparation/lancement nominatif, **Conversation v2** par époque et arrêt **STOP**),
- **Ressources** & **Événements** (sessions personnelles et ressources explicitement partagées, métadonnées/contenu/export borné),
- **Journal** (événements temps réel SSE avec reçu d'audit durable, **Tendances** UTC `1h/6h/24h/7j`, mode dégradé explicite sur 503 et retrait immédiat sur 403/révocation),
- **Workers**, **Brokers** (registre possédé), **Utilisateurs & Appartenances**, **Quotas et usage** (allocation `billable=false`), **Partages délégués** et **Configuration** (avec vérification à la demande **Intégrité de l'audit** via `GET /api/v1/human/admin/integrity`).

> **Note de périmètre V1 :** les opérations UI de sorties réseau (`egress_*`) et le transport sidecar egress runtime ne sont pas livrés dans cette V1 (`NotInThisBuild`). Le registre de politiques egress reste administrable hors UI via les routes API `/api/v1/egress/policies/*` (`policy_registry_only`).

## 5. Exécuter une session, comprendre un refus et exporter dans une destination neuve

Le cycle natif d'exécution associe :
1. **Préparation et lancement nominatif** par l'utilisateur authentifié (voir le [guide de contrôle de session](setup/session-control/README.fr.md)),
2. **Décision auditée** par le gateway (`rust-rules`, `local-openai` ou `typesafe`) et **réservation supervisée** par le broker owned,
3. **Copie filtrée** du projet original dans un volume isolé (`.git`, dépendances courantes et `.env` exclus ; l'original n'est jamais monté ni réécrit),
4. **Exécution confinée** (UID/GID non privilégié `1000:1000`, `readonly`, capacités supprimées, `no-new-privileges`, réseau `none` par défaut ou sortie médiée/contrôlée explicitement),
5. **Export vers une destination neuve** hors du projet original, vérifié par empreintes et synchronisé sur disque.

Pour vérifier l'intégrité cryptographique de la chaîne d'audit SQLite Store15 via le gateway avec le fichier de credential retourné dans `initial_operator.credential_file` par `initialize-native` :

```sh
"$AIGUARD_BIN" verify-audit \
  --gateway http://127.0.0.1:8787 \
  --credential-file "$AIGUARD_OPERATOR_CREDENTIAL"
```

Suivre les [étapes de signature et d'ancrage](setup/audit-signatures/README.fr.md) et affecter à `AIGUARD_CHECKPOINTS` le répertoire des enregistrements et à `AIGUARD_ANCHOR` le chemin de l'ancre de confiance. Pour comparer ensuite la base SQLite locale (`$AIGUARD_CONTROL/events.sqlite`) aux checkpoints signés et à une ancre de confiance externe (`--anchor` et `--checkpoint-dir` sont requis ensemble avec `--data`) :

```sh
"$AIGUARD_BIN" verify-audit \
  --gateway http://127.0.0.1:8787 \
  --credential-file "$AIGUARD_OPERATOR_CREDENTIAL" \
  --checkpoint-dir "$AIGUARD_CHECKPOINTS" \
  --anchor "$AIGUARD_ANCHOR" \
  --data "$AIGUARD_CONTROL/events.sqlite"
```

Le scénario suivant initialise le contrôle natif, vérifie la sauvegarde, exerce les décisions et la réservation, puis contrôle leur persistance après redémarrage du gateway :

```sh
cargo test --locked --offline --test v1_native_e2e owned_native_rust_rules_decision_backup_and_cold_restart_e2e -- --exact --nocapture
```

La recette séparée `owned_native_real_engine_execution_and_audit_e2e` lance un worker sur Docker ou Podman, vérifie la copie filtrée, l'export dans une nouvelle destination et l'intégrité du projet original. Ses prérequis, sa commande et les autres parcours figurent dans [le guide de recette](../tests/e2e/README.md).

## 6. Préparer Codex CLI ou Claude Code (périmètre V1)

> **Limite explicite V1 :** en V1 native, les commandes directes sans broker (`agentsandbox run`, `worker-status`, `worker-stop`) ont été retirées, et les profils broker `owned_execution` interdisent encore `providers_file`, `managed_clients: true` et `network != None`. **L'exécution brokered de Codex CLI ou Claude Code, les abonnements OAuth interactifs et le profil d'inférence interne ne sont donc pas livrés en CLI opérateur V1.** Les commandes ci-dessous préparent l'image worker épinglée et valident la résolution de profils (`providers init/status/check`) ; les parcours API réels qualifiés (Codex `gpt-6-luna`, Claude `claude-haiku-5-5`) s'exécutent via les harnais dédiés documentés dans [le guide de recette](../tests/e2e/README.md).

Construire l'image worker avec les versions exactes épinglées (aucun `latest` ni plage) :

```sh
"$AIGUARD_BIN" build --runtime docker --codex-version 0.165.0 --claude-code-version 2.1.140
```

Préparer les profils fournisseurs à partir d'un fichier `.env` local privé (`0600`) placé **hors du répertoire projet et hors de tout dépôt Git** (jamais dans `$AIGUARD_PROJECT/.env`), contenant uniquement les clés retenues (`OPENAI_API_KEY` et/ou `ANTHROPIC_API_KEY`) :

```sh
"$AIGUARD_BIN" providers init --config-dir "$AIGUARD_CONTROL" --env-file "$AIGUARD_PRIVATE/providers.env"
"$AIGUARD_BIN" providers status --config-dir "$AIGUARD_CONTROL" --json
"$AIGUARD_BIN" providers check --config-dir "$AIGUARD_CONTROL" --client claude-code --auth-mode api-key --model claude-haiku-5-5
```

- La sélection explicite prime : un abonnement demandé ne bascule jamais silencieusement vers une clé API facturée.
- Le contrôle ne transmet au worker que le credential minimal du client et du mode retenus, via un handoff privé (`AI_GUARD_PROVIDER_BOOTSTRAP`), jamais le `.env` complet et jamais dans `argv`.
- Pour Claude Code, utiliser explicitement `claude-haiku-5-5` (aucun alias ambigu `haiku`).
- Pour les abonnements OAuth, ai-guard n'extrait jamais automatiquement les caches OAuth ou le keychain hôte. Voir le [guide fournisseurs](setup/providers/README.fr.md) pour le détail des profils et des limites V1.

## Aller plus loin

- [Exploitation, sauvegarde et reprise](operations.md)
- [Contrat API](api.md) et [direction d'interface](ui.md)
- [Sécurité et modèle de menace](security.md) et [audits](engineering/AUDIT_RUN_3_20261130.md)
- [Déploiement entreprise](setup/enterprise/README.fr.md), [Kubernetes](setup/kubernetes/README.fr.md) et [Release / SBOM](setup/release/README.fr.md)
- [Stratégie de tests](engineering/TEST_STRATEGY.md) et [gates G01–G12](engineering/PRODUCTION_READINESS.md)
