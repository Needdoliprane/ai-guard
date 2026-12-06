# ai-guard

[English](README.md) · [Français](README.fr.md)

ai-guard est un contrôle open source, local first, pour exécuter des commandes supervisées dans des copies de projet isolées, avec autorisation de politique, audit durable par tenant, dashboard unifié OVPT, examen des changements et export vérifié vers une destination neuve.

La CLI et le broker Rust de confiance contrôlent les workers Docker/Podman. Un gateway Rust séparé porte les API et l’audit ; un dashboard Rust conteneurisé sert l’interface TypeScript statique (zéro dépendance npm d’exécution). Chaque tenant possède son périmètre authentifié et sa base SQLite Store15/Store16 (ou un stockage MySQL 8.4 TLS/mTLS aux limites V1 explicites). Les workers ne reçoivent ni socket du moteur de conteneurs ni montage du projet original. Lorsqu’il est explicitement activé par `--aifm-config <path>`, le même binaire gateway expose aussi la surface opt-in **Mode 2 AIFM-023** de contrôle machine par installation pour des Jobs Kubernetes `batch/v1` durcis ([EN](docs/aifm-integration.md) · [FR](docs/aifm-integration.fr.md)) ; lorsqu’il est explicitement activé par `--guard-v1-config <path>` (avec TLS/mTLS natif optionnel `--tls-cert`/`--tls-key`/`--mtls-ca-cert`), il expose la façade opt-in **Mode 3 Unleash GuardPort v1/v1.1** ([EN](docs/unleash-guard-v1.md) · [FR](docs/unleash-guard-v1.fr.md)). Omis par défaut, ces deux préfixes retournent un `404` opaque uniforme sans en-tête `Allow`.

L’usage local ne demande aucun compte cloud ai-guard. L’opérateur construit et distribue ses images depuis les Dockerfiles fournis ; aucune image publique ai-guard préconstruite n’est obligatoire. Le [quick start V1](docs/quickstart.md) et l’[index du manuel](docs/setup/README.fr.md) couvrent les parcours V1 et le contrat produit ; le [bilan de livraison V1](docs/engineering/V1_DELIVERY.md) et l’[état d’implémentation](docs/engineering/CURRENT_STATE.md) distinguent ce qui est livré, qualifié ou hors périmètre V1.

La qualification pour la production reste ouverte. Les limites explicites de la V1 — absence d’exécution brokered de Codex/Claude CLI sur les profils `owned_execution`, abonnements OAuth interactifs et inférence interne hors V1, transport sidecar egress runtime non livré, lancement de workers Kubernetes indisponible (`execution_available=false`), OIDC et rétention hors ligne absents sur MySQL, fédération multi-brokers physiques hors V1 — sont consignées dans le [registre de validation](docs/engineering/VALIDATION.md) et les [gates de production](docs/engineering/PRODUCTION_READINESS.md).

## Environnements de test rapide (`Makefile`)

Après un `git pull`, exécuter `make help` pour lister les cibles prêtes à l’emploi. Chaque cible vérifie les prérequis, compile les binaires Rust et le front/les images, démarre l’environnement choisi dans un dossier privé `0700` isolé (`$HOME/.ai-guard-dev`), puis affiche les URLs d’accès, les chemins `0600` des jetons à lire (jamais affichés en clair), les commandes de vérification et la commande d’arrêt propre :

```sh
make help                                  # Lister toutes les cibles, options et exemples
make native-local-sqlite PROFILE=debug     # Hôte natif SQLite Store15 + UI 2026 + rust-rules (le plus rapide)
make docker-local-sqlite ALLOW_ROOTFUL=1   # Full local Docker + SQLite (sans ALLOW_ROOTFUL=1 en rootless)
make podman-local-sqlite                   # Full local Podman rootless + SQLite
make docker-local-sqlite-rules ALLOW_ROOTFUL=1   # Docker + SQLite + rust-rules (0 clé API, 0 egress)
make docker-local-sqlite-jev ALLOW_ROOTFUL=1 JEV_KEY_FILE=~/.secrets/jev.key  # Docker + Jev TypeSafe réel
make docker-local-qwen ALLOW_ROOTFUL=1     # IA locale conteneurisée Qwen2.5-0.5B (<= 1 Go RAM)
make docker-local-sso ALLOW_ROOTFUL=1      # Découverte SSO OIDC Keycloak DEMO sous Docker (loopback)
make podman-local-sso                      # Découverte SSO OIDC Keycloak DEMO sous Podman (loopback)
make docker-local-mysql-tls                # MySQL 8.4 durci TLSv1.3 (REQUIRE SSL)
make docker-local-mysql-mtls               # MySQL 8.4 durci mTLS X.509 (REQUIRE X509)
make k8s-preflight                         # Prévol Kubernetes docker-desktop en lecture seule (0 mutation)
make status                                # État des services actifs et sondes /healthz
make verify-audit                          # Vérifier la chaîne cryptographique SQLite via le gateway
make down-all                              # Arrêter proprement toutes les piles (volumes & audits conservés)
```

## Démarrer en local

Il faut Git, la toolchain Rust sélectionnée par [rust-toolchain.toml](rust-toolchain.toml), un moteur Docker démarré avec Compose et un répertoire de projet à copier. Le mode rootless est exigé par défaut. Pour utiliser Docker Desktop ou un autre moteur qui ne déclare pas ce mode, ajouter `--allow-rootful-runtime` à `doctor`, `build` et `up` (et définir `"allow_rootful_runtime": true` dans le profil du broker owned). Lorsque le diagnostic du moteur retourne `rootless=false`, `up` écrit un avertissement sur la sortie d’erreur standard. Pour installer Podman en mode rootless avec un fournisseur Compose compatible, suivre le [guide local](docs/setup/local/README.fr.md).

Exécuter depuis la racine de la distribution source. Remplacer `AIGUARD_PROJECT` par un chemin absolu existant. Garder la configuration privée hors de ce projet et de ce checkout. Préparer les dépendances de construction et les images avant de déconnecter une installation hors ligne.

```sh
cargo build --release --locked
AIGUARD_BIN="$PWD/target/release/agentsandbox"
AIGUARD_DIAGNOSE="$PWD/target/release/ai-guard-diagnose"
AIGUARD_CONFIG="$HOME/.ai-guard"
AIGUARD_PROJECT="/absolute/path/to/your/existing/project"
AIGUARD_GATEWAY="http://127.0.0.1:8787"
"$AIGUARD_BIN" init --config-dir "$AIGUARD_CONFIG"
"$AIGUARD_BIN" doctor --runtime docker
"$AIGUARD_BIN" build --runtime docker --source .
```

`init` prépare le répertoire privé de configuration du contrôle (`0700`) sans créer de jetons techniques partagés `runner` ou `viewer`. Les installations natives V1 reposent sur des identités humaines nominatives (comptes locaux via `initialize-native` ou OIDC/SSO via `setup prepare`) et des identités broker enrôlées (`broker-identity enroll`), chacune adossée à sa base native SQLite Store15/Store16 ou MySQL configurée. Conserver configuration, credentials et données privés. Voir le [guide d’identité locale](docs/setup/identity/README.fr.md) ou le [guide SSO](docs/setup/sso/README.fr.md) pour amorcer comptes et sources possédées.

`build`, `up` et `down` préparent des copies privées bornées des entrées source sélectionnées avant de les remettre au moteur. Conserver le digest source affiché et le résultat réel de la commande. La [procédure de source préparée](docs/setup/local/README.fr.md#prepared-source) explique la liste fixe d’entrées, les exigences du répertoire temporaire, les refus et les copies conservées après une terminaison inconnue. Cette préparation ne prouve ni des images reproductibles ni une qualification runtime.

Avant de démarrer les services, inspecter la configuration :

```sh
"$AIGUARD_DIAGNOSE" --config-dir "$AIGUARD_CONFIG"
```

Le [diagnostic](docs/setup/diagnostics/README.fr.md) fonctionne en lecture seule et hors ligne par défaut. Il ne lance rien et signale ce qui n’est pas vérifié ou disponible. Il décrit par leurs métadonnées les fichiers que les fichiers inspectés désignent comme credential et signale ceux qu’il a ouverts avant d’identifier leur rôle. Il ne valide ni le contenu des credentials, ni l’accès au compte, ni l’intégrité SQLite, ni les checkpoints signés. Résoudre les erreurs et inconnues et lire les limites même lorsque le rapport affiche `OK`. Ajouter `--json` pour le rapport structuré.

La première initialisation sur un volume projet vide exige `--initialize-new` ainsi que l’identité nominative de l’opérateur local initial :

```sh
# Premier démarrage (initialise le Store local V1 et l'opérateur nominatif) :
"$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_CONFIG" \
  --initialize-new --initial-operator-name "Alice" --initial-operator-organization "local-org"

# Redémarrages ultérieurs de la pile déjà initialisée :
"$AIGUARD_BIN" up --runtime docker --source . --config-dir "$AIGUARD_CONFIG"
"$AIGUARD_BIN" healthcheck --url "$AIGUARD_GATEWAY/healthz" --url http://127.0.0.1:4000/healthz
```

Ouvrir `http://127.0.0.1:4000` et se connecter avec le credential opérateur nominatif privé créé par `--initialize-new` dans `$AIGUARD_CONFIG/native-local/credential` (ou avec un credential local créé par `initialize-native` / connexion OIDC SSO). Choisir le contexte personnel ou d’administration autorisé ; toutes les restrictions de rôle et de tenant sont appliquées côté serveur en Rust.

Le nom de pile par défaut est `agentsandbox`, avec les ports loopback ci-dessus. Pour une seconde pile, utiliser `--stack-name`, `--gateway-port` et `--dashboard-port` avec une configuration privée distincte. Transmettre son nom à `down` avec le même `--config-dir`, le même moteur et la même source. [Lancer une seconde pile](docs/setup/local/README.fr.md#named-stack) · [Consulter une pile CLI](docs/setup/local/README.fr.md#cli-up-stack)

## Lancer, suivre et examiner une session

Pour l’accès nominatif, suivre le [guide du dashboard owned](docs/setup/session-control/README.fr.md) et le [guide du broker de confiance](docs/setup/broker/README.fr.md#configurer-un-profil-dexécution-owned) pour enrôler un broker owned (`broker serve --enforcer-full3-new <role>`), provisionner et lancer une cible de session, vérifier les reçus durables, reprendre après perte du reçu de lancement et contrôler la livraison d’une consigne. Les commandes directes héritées `run` (sans `--broker-*`), `worker-status`, `worker-resume`, `worker-stop` et `export-workspace` ont été supprimées en V1.

Chaque worker s’exécute dans un conteneur confiné sur une copie filtrée du workspace (`.env` et fichiers de contrôle exclus), avec `--pull=never`, racine en lecture seule, capacités retirées et `network=none` par défaut. Admission, démarrage observé, fin d’exécution et export sont des faits audités distincts :

- **Vérifier la chaîne locale** avec un credential opérateur nominatif disposant de `read_tenant_metadata` (`--credential-file "$AIGUARD_CONFIG/native-local/credential"`, [procédure de vérification d’audit](docs/setup/local/README.fr.md#vérifier-laudit-avec-un-credential-opérateur-nominatif)). Les [checkpoints signés et vérifications anti-rollback avec ancre indépendante](docs/setup/audit-signatures/README.fr.md) sont des opérations hors ligne distinctes.
- **Examiner et exporter les changements** via `agentsandbox broker export` uniquement vers une destination **neuve** hors du projet original, avec retrait des bits d’exécution et sans jamais réécrire le projet original automatiquement ([examiner et exporter](docs/setup/local/README.fr.md#examiner-et-exporter-les-changements)).
- **Consulter, réconcilier ou arrêter** une session active ou interrompue via le plan de contrôle owned et `agentsandbox broker status` / `broker cancel` sans réutiliser un claim de démarrage consommé ni supprimer de volumes pour masquer un état inconnu ([réconcilier](docs/setup/local/README.fr.md#réconcilier-le-worker-enregistré) · [arrêter et redémarrer](docs/setup/local/README.fr.md#arrêter-conserver-les-données-et-redémarrer)).

## Choisir identité, IA et déploiement

L’[index de configuration](docs/setup/README.fr.md) précise les consommateurs de fichiers, les exemples publics et leurs combinaisons. Identité, authentification fournisseur, moteur de décision et permissions réseau sont des choix indépendants.

| Besoin | Guide |
|---|---|
| Docker/Podman, configuration personnalisée, première session et reprise | [Poste local](docs/setup/local/README.fr.md) |
| Diagnostiquer une configuration avant lancement | [Diagnostic opérateur](docs/setup/diagnostics/README.fr.md) |
| Codex / Claude Code, abonnement ou API | [Fournisseurs IA](docs/setup/providers/README.fr.md) |
| Comptes locaux nominatifs sans IdP | [Identité locale](docs/setup/identity/README.fr.md) |
| SSO Web/CLI ai-guard et DEMO Keycloak locale explicitement activée | [Configuration SSO](docs/setup/sso/README.fr.md) · [Fournisseur Keycloak](docs/setup/keycloak/README.fr.md) |
| Petit modèle de décision local et TLS vérifié | [IA locale](docs/setup/local-ai/README.fr.md) · [TLS](docs/setup/local-ai/TLS.fr.md) |
| Tenants administrés, AC privées, inférence interne et exigences cloud | [Configuration entreprise](docs/setup/enterprise/README.fr.md) |
| Autorité Kubernetes et inspection en lecture seule | [Kubernetes](docs/setup/kubernetes/README.fr.md) ; lancement de workers indisponible |

Pour préparer Codex CLI / Claude Code, `agentsandbox build` épingle les versions exactes des clients et `agentsandbox providers init|status|check` valide les profils fournisseurs et la sélection explicite `--client`, `--auth-mode` et `--client-profile` (une demande d’abonnement ne devient jamais silencieusement une requête API facturée ; la connexion fournisseur reste distincte de la connexion ai-guard). **Limite de périmètre V1 :** la commande directe sans broker `agentsandbox run` a été supprimée en V1, et les profils broker `owned_execution` interdisent encore `providers_file`, `managed_clients: true` et `network != None` — l’exécution brokered de Codex/Claude CLI, les abonnements OAuth interactifs et l’inférence interne administrée restent hors périmètre V1 (voir le [guide fournisseurs](docs/setup/providers/README.fr.md) et le [guide entreprise](docs/setup/enterprise/README.fr.md)).

Les exemples ne contiennent que des valeurs publiques. Créer un **nouveau** fichier de configuration privé pour en adapter un, conserver credentials et données existants et référencer les secrets par leur chemin privé. Compose lit les exemples env via `--env-file` ; la CLI Rust ne source pas dotenv. Aucun credential dans argv, Git, captures d’écran ou workspace exporté. Un relevé d’allocation de ressources n’est pas une facture de CPU consommé ; un avis modèle ne lève aucun refus obligatoire de politique, d’audit ou de runtime.

[Exploitation](docs/operations.md) · [API](docs/api.md) · [Sécurité](docs/security.md) · [Architecture](docs/architecture.md) · [Licence](LICENSE)

## Contribuer

Le code applicatif hors frontend est en Rust. [AGENTS.md](AGENTS.md) précise architecture, règles et vérifications ciblées. Un changement de comportement met à jour les guides anglais/français et les exemples dans le même lot. Les essais auxiliaires Keycloak, Qwen et AC de test restent locaux et ignorés ; les régressions de sécurité et de runtime du produit restent dans le dépôt.

Apache-2.0. Les vulnérabilités se signalent en privé par les GitHub Security Advisories ; voir [SECURITY.fr.md](SECURITY.fr.md) ([EN](SECURITY.md)).

## Guides complémentaires

- [Recettes de bout en bout pour les piles isolées, les essais fournisseurs et les contrôles Playwright](tests/e2e/README.md).
- [Runtime Kubernetes V2 : mécanismes logiciels, effets produit fermés et plan de qualification cluster réel](docs/setup/kubernetes-runtime/README.fr.md).
- [Métadonnées release : manifest/verify hors ligne, provenance déclarée et limites de qualification](docs/setup/release/README.fr.md).
- [Installer depuis une release GitHub](docs/setup/release/install.fr.md).
