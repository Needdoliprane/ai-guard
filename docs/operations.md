# Exploiter ai-guard

Ce guide décrit l'exploitation native V1 d'ai-guard sur sources humaines possédées (`owned_sources`, Store15/Store16) : initialisation d'une installation privée, démarrage du plan de contrôle, exécution via broker owned, intégrité d'audit, sauvegardes vérifiées, rétention, checkpoints signés, arrêt et reprise.

## Ce que lance le produit

Le binaire `agentsandbox` est un programme Rust. Sur le poste de confiance, il appelle exclusivement la CLI `docker` ou `podman` avec un tableau d'arguments ; il n'exécute aucune commande métier dans un shell hôte. Sans moteur disponible, la commande échoue. Gateway et dashboard sont des conteneurs distincts sur un réseau interne. Un troisième conteneur de contrôle, `ingress`, publie uniquement leurs accès loopback via un relais Rust sans secrets, données ni socket montés. Lui seul rejoint aussi un bridge de publication. Les inspections conservées ne montrent aucune route par défaut IPv4 dans les deux services internes ; les autres canaux de sortie restent à qualifier. Les workers sont créés séparément pour chaque session et ne rejoignent jamais ces réseaux de contrôle/publication.

Le projet original n'est pas monté dans un conteneur. Le broker prépare une archive filtrée depuis la source autorisée, crée le volume propre à la session et importe l'archive via stdin dans un worker non privilégié. Les modifications restent dans ce volume. `agentsandbox broker export` écrit une copie vérifiée dans un **nouveau répertoire extérieur au projet original**.

Le mode normal exige un moteur rootless. Docker Desktop peut annoncer un daemon non rootless dans sa VM ; `--allow-rootful-runtime` autorise explicitement ce cas. La présence d'une VM n'est pas interprétée comme une preuve d'équivalence au mode rootless. Le [diagnostic runtime](../src/runtime.rs) lit le mode annoncé par le moteur ; ce parcours ne produit actuellement aucun événement `runtime.security_downgrade`. Podman cible son fonctionnement rootless, avec `keep-id:uid=1000,gid=1000` pour les workers et le profil pré-armé `podman_minimal`.

**Statut de validation :** consulter [VALIDATION.md](engineering/VALIDATION.md) et [CURRENT_STATE.md](engineering/CURRENT_STATE.md) pour le candidat, les plateformes et les versions réellement vérifiés. Aucune mention documentaire ne remplace une preuve d'exécution qualifiée.

## Prérequis

Choisir le mode d'identité séparément du fournisseur IA : [accès local nominatif](setup/identity/README.fr.md) ou [SSO Web/CLI OIDC avec PKCE](setup/sso/README.fr.md). En V1 native, aucune clé technique partagée `runner` ou `viewer` n'est créée ; toute option héritée `--runner-token-file` ou `--viewer-token-file` est refusée fail-closed. Utiliser des versions correspondantes du gateway, du dashboard, du broker et du CLI. Le mode local hors ligne reste indépendant de tout IdP.

- Rust **1.99.1**, fixé dans `rust-toolchain.toml`, pour compiler les binaires hôtes (`agentsandbox`, `ai-guard-diagnose`, `ai-guard-audit-checkpoint`). La compilation de l'image de contrôle utilise la même version.
- Docker Engine avec Compose, ou Podman rootless avec un fournisseur `podman compose` installé. `agentsandbox doctor` interroge réellement `info` et `version`.
- Node **24** est utilisé dans les étapes de build des images (non requis sur l'hôte). Le build de l'interface utilise son lockfile npm.
- Le gateway utilise par défaut `127.0.0.1:8787` et le dashboard `127.0.0.1:4000`. Pour une seconde pile Compose, attribuer deux ports libres avec `--gateway-port` et `--dashboard-port` et choisir un `--stack-name` et un `--config-dir` distincts ([lancer une seconde pile](setup/local/README.fr.md#named-stack)).
- Le code de copie, de verrous et de fichiers privés nécessite Unix. Les quatre couples Linux x86_64/macOS ARM64 × Docker/Podman exigent chacun leurs propres preuves.

Les Dockerfiles du contrôle et du worker épinglent chaque image de base externe par son digest SHA-256. L'image du plan de contrôle (`images/control.Dockerfile`) utilise un runtime distroless zéro-shell `gcr.io/distroless/cc-debian13:nonroot` (compilé sur `rust:1.99.1-trixie`, sans `/bin/sh`, `apt`, `curl`, `wget` ni `python3`) et s'appuie sur `agentsandbox container-init` pour l'initialisation des répertoires privés et des projections en environnement Kubernetes ; les images `images/worker.Dockerfile` et `images/unleash-worker.Dockerfile` conservent uniquement les outils de sandbox/checkpoint requis par contrat produit, confinés hors du plan de contrôle. Les paquets système des workers proviennent des dépôts APT configurés au moment de la construction ; conserver un instantané des dépôts et des versions de paquets utilisés pour reproduire cette partie. [Guide de publication](setup/release/README.fr.md)

## Initialisation et démarrage natifs (V1)

### 1. Pile Compose locale (poste de développement ou essai)

Depuis la racine du dépôt, préparer la configuration, diagnostiquer le moteur, construire les images et démarrer la pile avec création explicite de l'opérateur nominatif initial :

```sh
cargo build --release --locked
AIGUARD_CONFIG="$HOME/.ai-guard-config"
./target/release/agentsandbox init --config-dir "$AIGUARD_CONFIG"
./target/release/agentsandbox doctor --runtime docker
./target/release/agentsandbox build --runtime docker --source .
./target/release/agentsandbox up --runtime docker --source . --config-dir "$AIGUARD_CONFIG" \
  --initialize-new --initial-operator-name "Admin Local" --initial-operator-organization "Local"
```

- Au **premier démarrage**, `--initialize-new` crée un Store15/Store16 natif neuf et le compte opérateur nominatif local. Le credential privé de cet opérateur est écrit dans `"$AIGUARD_CONFIG/native-local/credential"` (`0600`) ; la CLI n'affiche jamais sa valeur.
- Aux **redémarrages suivants**, omettre `--initialize-new` et les options `--initial-operator-*` :

```sh
./target/release/agentsandbox up --runtime docker --source . --config-dir "$AIGUARD_CONFIG"
```

- Pour Podman, remplacer `--runtime docker` par `--runtime podman`. Pour Docker Desktop avec daemon non rootless, ajouter explicitement `--allow-rootful-runtime` à `doctor`, `build` et `up`.
- Après le succès de Compose, `up` attend jusqu'à 45 secondes que le gateway et le dashboard authentifient le même opérateur nominatif sur le Store local. En cas d'échec, `up` renvoie une erreur et laisse la pile en place pour diagnostic ; l'arrêter avec `down` en reprenant les mêmes options ([consulter une pile CLI](setup/local/README.fr.md#cli-up-stack)).

Avant toute commande de build ou Compose du moteur, `build`, `up` et `down` copient leurs entrées dans un répertoire privé `ai-guard-distribution-*` sous `TMPDIR` et ne désignent au moteur que cette copie ([sources préparées](setup/local/README.fr.md#prepared-source), [interruption et délais](setup/local/README.fr.md#interrupt-build-or-compose), [reprise](setup/local/README.fr.md#prepared-source-retained)).

### 2. Installation autonome par sources humaines possédées (`initialize-native`)

Pour initialiser directement une installation native hors Compose (Store15/Store16), créer d'abord un répertoire parent privé en mode `0700` (le `$HOME` ordinaire en `0755` est refusé comme parent direct), puis initialiser la fermeture possédée :

```sh
install -d -m 0700 "$HOME/.ai-guard-private"
AIGUARD_CONTROL="$HOME/.ai-guard-private/native"

./target/release/agentsandbox human-sources initialize-native \
  --output-dir "$AIGUARD_CONTROL" \
  --tenant-id local \
  --initial-operator-name "Admin Local" \
  --initial-operator-organization "Local"
```

Cette commande crée notamment :
- `"$AIGUARD_CONTROL/closure/manifest.json"` (manifeste de fermeture) ;
- `"$AIGUARD_CONTROL/tenants.json"` (registre de tenants owned) ;
- `"$AIGUARD_CONTROL/events.sqlite"` (Store natif du tenant, mode `0600`) ;
- `"$AIGUARD_CONTROL/closure/initial-operator/credential"` (credential privé de l'opérateur nominatif initial, mode `0600`, également retourné dans `initial_operator.credential_file`).

Démarrer ensuite le gateway et le dashboard en mode `owned_sources` avec les références explicites de cette fermeture :

```sh
./target/release/agentsandbox gateway \
  --listen 127.0.0.1:8787 \
  --control-listen 127.0.0.1:8788 \
  --human-source-mode owned_sources \
  --human-sources-manifest "$AIGUARD_CONTROL/closure/manifest.json" \
  --tenants-file "$AIGUARD_CONTROL/tenants.json" \
  --human-control-config-revision 1 \
  --policy policies/default.json \
  --jev-backend rust-rules
```

```sh
./target/release/agentsandbox dashboard \
  --listen 127.0.0.1:4000 \
  --upstream http://127.0.0.1:8787 \
  --human-source-mode owned_sources \
  --shared-tenants \
  --front-dir front/dist
```

Pour l'OIDC facultatif, ajouter `--oidc-config <fichier-privé>` et `--human-oidc-mapping-revision <révision>` au gateway, et `--oidc-web-origin <origine-publique>` au dashboard ([guide SSO](setup/sso/README.fr.md)). Derrière un reverse proxy et `ingress` (Kubernetes), associer `--oidc-trust-relay-client-key` (gateway), `--trust-ingress-client-key` (dashboard, protégé par NetworkPolicy) et `--trusted-forwarder <CIDR,…>` (ingress) pour isoler les seaux anonymes par client ([guide SSO](setup/sso/README.fr.md#démarrer-ou-rouvrir-les-services-oidc-natifs-v1)). En déploiement derrière `ingress`, isoler `--control-listen` via `--control-upstream` ([transport de contrôle](setup/local/README.fr.md#transport-explicite-de-contrôle)).

Pour vérifier les fichiers de configuration avant démarrage, lancer `ai-guard-diagnose` (voir le [guide de diagnostic](setup/diagnostics/README.fr.md)).

### Programme et cible du moteur

Le broker ne recherche pas Docker ou Podman dans le `PATH` ambiant. Il vérifie des emplacements d'installation connus ; une installation personnalisée demande `--runtime-program /chemin/absolu/vers/docker` (ou Podman) et, si nécessaire, `--runtime-endpoint`. Le programme, ses liens et sa cible doivent rester hors du projet importé ; le fichier exécutable et son répertoire final doivent appartenir à root ou au compte de contrôle, sans écriture groupe/autres. L'enfant reçoit un environnement reconstruit : les variables ambiantes `DOCKER_HOST`, `DOCKER_CONTEXT` et sélecteurs Podman ne sont pas reprises.

### Relais HTTP : corps et échanges

L'ingress dispose de deux budgets indépendants : **16 corps de requête à lire** et **64 échanges avec le service amont**. Chaque corps est limité à **256 Kio**, avec **5 secondes au total** et **2 secondes sans nouveau fragment**. Un pool plein renvoie HTTP **429** ; un dépassement de délai renvoie **408** ; un corps trop grand renvoie **413**. Les canaux de contrôle dédiés `/control/` disposent de leur destination isolée (`16` emplacements contrôle / `4` emplacements présence broker par tenant). Ces capacités sont fixées dans le binaire.

## Stockage SQLite, epoch owned et reprise des descripteurs

### Répertoire SQLite privé

Le stockage SQLite exige un répertoire parent dédié, appartenant à l'UID effectif avec mode `0700`, et une chaîne de parents non modifiable par un autre utilisateur. Le fichier principal et les sidecars présents (`-wal`, `-shm`, `-journal`) doivent être réguliers, à lien unique, appartenir au même UID et être `0600`, sans ACL non admise. Un emplacement existant non conforme est refusé sans réparation automatique.

Le **nom final du fichier SQLite est limité à ASCII**. Les suffixes `-wal`, `-shm`, `-journal` et le préfixe `.ai-guard-sqlite-` sont réservés, quelle que soit la casse ASCII. Le verrou d'initialisation séparé est propre au répertoire et son attente est bornée à 5 secondes ; ne jamais le supprimer pour contourner une erreur.

Pour corriger un mode de répertoire non conforme (par exemple `0755`) avant redémarrage : arrêter le gateway **et tous les brokers/consommateurs**, suspendre leurs redémarrages automatiques, relever UID/modes/ACL/liens, prendre une sauvegarde vérifiée (`audit-backup create`), puis appliquer `chmod 0700 /chemin/absolu/prive` uniquement si le mode du répertoire est le seul écart (jamais `chmod -R`). Un mode antérieur permissif peut signaler une exposition passée que la correction de permissions ne rétro-qualifie pas. Voir aussi les limites de corruption et de verrous [SQLite](https://www.sqlite.org/howtocorrupt.html) et [WAL](https://www.sqlite.org/wal.html).

### Pénurie transitoire de descripteurs d'audit

Lorsqu'une vérification des fichiers de la base reçoit `EMFILE` ou `ENFILE`, le Store refuse l'opération (HTTP **503** côté gateway) sans accorder d'autorisation. Une fois les descripteurs disponibles, le prochain accès autorisé revérifie un même snapshot SQLite (identité des fichiers, schéma, liaison tenant, métadonnées, quota, témoin anti-recul, et chaîne d'événements/projections si modifiés hors transaction contrôlée) avant de rétablir l'autorité. `/healthz` ne déclenche pas cette réconciliation.

Une erreur `EIO`, une identité substituée, une corruption ou un verrou empoisonné maintiennent l'invalidation permanente de l'origine : aucune option opérateur ne la force. Préserver les fichiers pour diagnostic.

### Taille du Store owned et epoch de 12 secondes

Chaque transaction contrôlée sur un Store owned s'exécute sous un epoch borné à **12 secondes** (`MAX_EPOCH_TIME`). Chaque ouverture (démarrage du gateway ou commande hors ligne) vérifie tout le Store hors epoch. Si un autre processus écrit directement dans le fichier SQLite ou modifie la base hors transaction contrôlée, la transaction suivante revérifie tout le Store sous son epoch et peut refuser avec `human_authority_epoch_expired` sur un très gros Store. Pour reprendre : arrêter le gateway, vérifier qu'aucun autre processus n'écrit les fichiers du Store, puis redémarrer le gateway ([mesures et limites détaillées](setup/local/README.fr.md#taille-du-store-durée-douverture-et-epoch-owned)).

## Audit, sorties et couverture

### Vérifier la chaîne d'audit en ligne (`verify-audit`)

Utiliser un fichier privé de credential opérateur nominatif disposant d'un contexte d'administration actif muni de `ReadTenantMetadata` (par exemple `"$AIGUARD_CONFIG/native-local/credential"` en Compose ou `"$AIGUARD_CONTROL/closure/initial-operator/credential"` après `initialize-native`) :

```sh
./target/release/agentsandbox verify-audit \
  --gateway http://127.0.0.1:8787 \
  --credential-file "$AIGUARD_CONTROL/closure/initial-operator/credential"
```

- Passer `--context <CONTEXT_ID>` si l'opérateur détient plusieurs contextes d'administration correspondants.
- Pour ajouter la vérification des checkpoints signés hors ligne et des archives de rétention dans la même commande :

```sh
./target/release/agentsandbox verify-audit \
  --gateway http://127.0.0.1:8787 \
  --credential-file "$AIGUARD_CONTROL/closure/initial-operator/credential" \
  --checkpoint-dir "$SIGNING/checkpoints" \
  --anchor "$HOLDER/anchor-2.json" \
  --data "$AIGUARD_CONTROL/events.sqlite" \
  --archive-dir "$ARCHIVES/segment-0001"
```

- Passer `--viewer-token-file` est refusé fail-closed en V1.
- Répéter `--archive-dir` pour chaque segment du registre de rétention ; une archive requise manquante fait échouer la commande.

### Portée cryptographique des checkpoints signés et intégrité SQLite (`PRAGMA integrity_check`)

- Les **checkpoints signés** (`ai-guard-audit-checkpoint` et `verify-audit --checkpoint-dir ... --anchor ...`) protègent et vérifient la **chaîne cryptographique d'événements** (`events` et ses positions signées par rapport à une ancre de confiance externe hors du stockage contrôlé). Ils ne couvrent pas directement la structure physique B-tree des index SQLite dérivés.
- L'intégrité structurelle de SQLite et des **index de projection** est vérifiée par **`PRAGMA integrity_check`** lors de l'ouverture du Store, lors de la vérification et lors d'une sauvegarde vérifiée (`audit-backup create` / `audit-backup verify`). Une base dont les projections ou index sont corrompus est refusée même si l'en-tête semble lisible ; ne jamais ignorer ni réparer silencieusement une corruption détectée.
- `verify-audit` sans checkpoint signé vérifie uniquement la chaîne locale du gateway et ne détecte pas une réécriture complète cohérente ni un rollback total du fichier SQLite.

### Checkpoints signés hors ligne (`ai-guard-audit-checkpoint`)

Le binaire dédié `ai-guard-audit-checkpoint` gère hors ligne les clés Ed25519 (`key init`, `key show`), l'ancre de confiance externe (`anchor init`, `anchor advance`, `anchor approve-rotation`), la signature de la tête d'audit (`create`), la rotation (`rotate-key`), la vérification (`verify`), le diagnostic (`diagnose`) et l'export de bundle de preuve (`export`). Chaque commande renvoie un document JSON et sort en `0` (succès), `2` (refus d'intégrité/confiance/périmètre) ou `1` (erreur opérationnelle). Voir le [guide complet des signatures d'audit](setup/audit-signatures/README.fr.md).

### Sauvegarde vérifiée d'un Store natif (`audit-backup`)

Toutes les commandes `audit-backup create` ouvrent la fermeture possédée en prenant les verrous propriétaires (ce qui enregistre une incarnation de contrôle) : arrêter d'abord gateway, dashboard, ingress et brokers, puis attester `--confirm-control-stopped`.

```sh
./target/release/agentsandbox audit-backup create \
  --tenant-id local \
  --human-sources-manifest "$AIGUARD_CONTROL/closure/manifest.json" \
  --tenants-file "$AIGUARD_CONTROL/tenants.json" \
  --human-control-config-revision 1 \
  --backup-dir /chemin/prive/sauvegardes/local-2026-12-01 \
  --confirm-control-stopped
```

Pour revérifier la sauvegarde hors ligne (sans ouvrir la base vivante ; contrôle le manifeste, les SHA-256, la chaîne d'événements et l'intégrité SQLite `PRAGMA integrity_check`) :

```sh
./target/release/agentsandbox audit-backup verify \
  --tenant-id local \
  --backup-dir /chemin/prive/sauvegardes/local-2026-12-01
```

**Frontière de restauration V1 :** `audit-backup` expose `create` et `verify` ; la remise en service d'une sauvegarde restaurée est **hors périmètre V1** ([décision du 29 novembre 2026](engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)). Recopier `events.sqlite` à la main à la place d'un Store actif ne constitue pas une restauration valide : le manifeste possédé lie la base à l'identité physique de son fichier, et une copie antérieure sans fencing peut ressusciter des claims ou masquer des événements. Conserver les sauvegardes vérifiées pour inspection hors ligne et diagnostic.

### Rétention et archivage hors ligne (`audit-retention`)

Sur le même périmètre arrêté (`--confirm-control-stopped`), `agentsandbox audit-retention` planifie, exporte, vérifie et applique l'archivage d'un préfixe clos d'événements pour un Store natif (voir le [guide de rétention](setup/audit-retention/README.fr.md)) :

```sh
./target/release/agentsandbox audit-retention plan \
  --tenant-id local \
  --human-sources-manifest "$AIGUARD_CONTROL/closure/manifest.json" \
  --tenants-file "$AIGUARD_CONTROL/tenants.json" \
  --human-control-config-revision 1 \
  --policy /chemin/prive/retention-policy.json \
  --checkpoint-dir "$SIGNING/checkpoints" \
  --confirm-control-stopped

./target/release/agentsandbox audit-retention apply \
  --tenant-id local \
  --human-sources-manifest "$AIGUARD_CONTROL/closure/manifest.json" \
  --tenants-file "$AIGUARD_CONTROL/tenants.json" \
  --human-control-config-revision 1 \
  --policy /chemin/prive/retention-policy.json \
  --through-seq <LAST_SEQ> \
  --expect-plan <PLAN_SHA256> \
  --archive-dir /chemin/prive/archives/segment-0001 \
  --checkpoint-dir "$SIGNING/checkpoints" \
  --confirm-control-stopped

./target/release/agentsandbox audit-retention verify \
  --tenant-id local \
  --human-sources-manifest "$AIGUARD_CONTROL/closure/manifest.json" \
  --tenants-file "$AIGUARD_CONTROL/tenants.json" \
  --human-control-config-revision 1 \
  --archive-dir /chemin/prive/archives/segment-0001 \
  --confirm-control-stopped

./target/release/agentsandbox audit-retention export \
  --tenant-id local \
  --human-sources-manifest "$AIGUARD_CONTROL/closure/manifest.json" \
  --tenants-file "$AIGUARD_CONTROL/tenants.json" \
  --human-control-config-revision 1 \
  --archive-dir /chemin/prive/exports/range-0001 \
  --confirm-control-stopped
```

(Passer `--without-signed-checkpoints` à `plan` et `apply` uniquement lorsque le tenant n'a aucun checkpoint signé.)

### Couverture, provenance et masquage

- Distinguer `provenance` (`observed`, `declared`, `inferred`) de `coverage`. Les [adaptateurs fournisseurs](../src/adapters.rs) émettent `provenance=declared` pour les outils déclarés par un agent ; capturer une déclaration ne prouve ni l'effet observé ni une médiation préalable des commandes imbriquées ou appels Web/MCP distants.
- Les erreurs, sorties capturées (plafonnées à 256 Kio drainés et 8 Kio retenus par flux si capture activée) et événements structurés sont expurgés des secrets connus avant persistance. Ce filtrage n'est pas un détecteur universel de secrets arbitraires.
- Les avertissements non fatals des chemins de révocation et de kill-switch du gateway (propagation vers AIFM, terminaison du warm-pool, rattrapage d'audit des révocations GuardPort, réconciliation des sessions persistantes) sortent sur `stdout` en NDJSON (`service` `ai-guard-gateway`, `level` `warn`, ou `error` si une tâche de réconciliation panique, avec `tenant_id` et `data_workspace_id` structurés lorsqu'ils sont dans le contexte), le diagnostic restant dans `message`.
- L'audit obligatoire indisponible bloque le lancement et les mutations contrôlées ; aucune exécution n'est admise sans acquittement durable.

## Copie, bornes et export vérifié

La copie filtrée refuse les liens symboliques/physiques, FIFO, périphériques et fichiers spéciaux (`O_NOFOLLOW` sur Unix). Elle exclut les noms sensibles et caches connus (`.git`, `.env`, `.env.*`, `.ssh`, `.aws`, `.azure`, `.gnupg`, `.kube`, `.agentsandbox`, `secrets`, `mounted-secrets`, `credentials`, `.npmrc`, `.pypirc`, `.netrc`, `.pem`, `.key`, `.p12`, `.pfx`, `.keystore`, `node_modules`, `target`, `.venv`, `venv`).

| Borne | Valeur |
|---|---:|
| Entrées importées/exportées, répertoires compris | 20 000 |
| Données de fichiers cumulées | 128 Mio |
| Un fichier | 32 Mio |
| Chemin relatif | 4 096 octets UTF-8 |
| Archive capturée pour un export | 128 Mio + 20 000 × 2 048 octets + 1 Mio |
| Import/export conteneurisé | 120 s chacun |
| Timeout métier configurable | 1 à 86 400 s |

En V1, l'export d'une opération terminée passe par le broker owned vers une **destination neuve** située sous une racine d'export autorisée dans le profil du broker (jamais dans le projet original) :

```sh
./target/release/agentsandbox broker export \
  --broker-config "$AIGUARD_BROKER_CONFIG" \
  --profile "$AIGUARD_BROKER_PROFILE" \
  --operation-id "$AIGUARD_OPERATION" \
  --destination "$HOME/ai-guard-export-new"
```

L'export applique la [politique de filtrage d'export](setup/local/README.fr.md#examiner-et-exporter-les-changements) (omission des métadonnées d'outils comme `.husky`, `.envrc`, `.vscode`, `.gitattributes`, refus des arbres de forme Git, fichiers réguliers écrits en `0644`). **Le contenu exporté reste non fiable** : relire les fichiers avant de les ouvrir dans un outil ou de les reporter dans le projet source.

## Consulter, arrêter et reprendre un worker

En V1, le cycle de vie des workers est géré exclusivement par un **broker owned** doté d'une identité enregistrée (`agentsandbox human-sources broker-identity enroll`, voir [contrôle de fédération](setup/federation-control/README.fr.md)) et d'un rôle explicite de gardien Full3 ([guide broker](setup/broker/README.fr.md)).

### Démarrer et redémarrer le broker owned

- **Premier démarrage** (création d'un rôle Full3 scellé neuf) :

```sh
./target/release/agentsandbox broker serve \
  --config "$AIGUARD_BROKER_CONFIG" \
  --enforcer-full3-new full3-local
```

- **Redémarrage** sur un rôle Full3 scellé existant :

```sh
./target/release/agentsandbox broker serve \
  --config "$AIGUARD_BROKER_CONFIG" \
  --enforcer-full3-existing full3-local
```

- **Mode reprise STOP uniquement** après panne du broker (n'ouvre pas l'admission) :

```sh
./target/release/agentsandbox broker serve \
  --config "$AIGUARD_BROKER_CONFIG" \
  --recovery-only \
  --enforcer-role full3-local
```

### Exécuter, consulter, arrêter et réconcilier

Après provisionnement de la cible de session (`human-sources provision-session-target`) et préparation/lancement nominatif par l'utilisateur ([contrôle de session](setup/session-control/README.fr.md)) :

```sh
# Exécuter un lancement engagé désigné pour ce broker
./target/release/agentsandbox broker execute-launch \
  --broker-config "$AIGUARD_BROKER_CONFIG" \
  --profile "$AIGUARD_BROKER_PROFILE" \
  --launch-operation-id "$AIGUARD_LAUNCH_OP"

# Consulter le journal, le statut et le résultat durable
./target/release/agentsandbox broker list --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE"
./target/release/agentsandbox broker status --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_OPERATION"
./target/release/agentsandbox broker result --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_OPERATION"

# Consulter la reprise ou réconcilier la même opération (sans renouveler un claim consommé)
./target/release/agentsandbox broker recovery-status --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_OPERATION"
./target/release/agentsandbox broker recovery-inventory --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE"
./target/release/agentsandbox broker resume --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_OPERATION"
```

Pour arrêter une session en cours :
1. **Arrêt humain via le plan de contrôle** (contexte personnel autorisé) : `POST /api/v1/human/owned/sessions/{session_id}/stop` avec `{"version":1,"operation_id":"<uuid>"}` ([contrôle de session](setup/session-control/README.fr.md#arrêter-une-session-native)).
2. **Arrêt local d'urgence sur l'hôte du broker** :

```sh
./target/release/agentsandbox broker cancel \
  --broker-config "$AIGUARD_BROKER_CONFIG" \
  --profile "$AIGUARD_BROKER_PROFILE" \
  --operation-id "$AIGUARD_OPERATION"
```

3. **Arrêt de la pile Compose de contrôle** (sans `-v`, conserve les volumes d'audit et de session) :

```sh
./target/release/agentsandbox down --runtime docker --source . --config-dir "$AIGUARD_CONFIG"
```

Un accusé de demande d'arrêt ne prouve pas à lui seul la fin terminale du conteneur : vérifier l'état durable avant de considérer la session terminée. Le gateway, le dashboard et l'ingress disposent d'un drainage HTTP de 5 secondes après `SIGINT`/`SIGTERM` ; les flux SSE se reconnectent ensuite à leur dernier curseur. Ne jamais utiliser `down -v`, `prune` ou la suppression manuelle de journaux/bases pour réparer une erreur. Après export vérifié, un administrateur peut supprimer explicitement un volume de travail identifié par son nom exact (`docker volume rm "$VOLUME_NAME"` ou équivalent Podman).

## Jev optionnel

Le gateway distingue explicitement trois moteurs de décision sélectionnables par `--jev-backend` (ou `JEV_BACKEND`), sans basculement silencieux en cas de panne. Lorsque `--jev-backend` (et `JEV_BACKEND`) sont omis sans URL Jev héritée, le juge additionnel est **désactivé** (`Disabled`) et seule la politique Rust obligatoire s'applique :

| Moteur (`--jev-backend`) | Comportement et portée |
|---|---|
| *(omis)* (`Disabled`, défaut) | Aucun juge Jev additionnel : la politique Rust obligatoire s'applique seule. |
| `rust-rules` | Catalogue de veto Rust déterministe sans modèle, hors ligne, appliqué après la politique obligatoire. Couverture sémantique incomplète et imparfaite ; ne garantit pas la compréhension des effets transitifs. Catalogue optionnel via `--jev-rules-catalog`. |
| `local-openai` | Petit modèle local conteneurisé compatible OpenAI (`--jev-local-url`, `--jev-local-model`, `--jev-local-timeout-seconds`, `--jev-local-key-file` optionnel, `--jev-ca-file` ou `--jev-allow-local-http` sur loopback). Sortie validée et bornée ; voir le [guide d'inférence locale](setup/local-ai/README.fr.md). |
| `typesafe` | Client Jev réel sur `https://api.typesafe.ai/v1/systemone` (`--jev-url`, `--jev-key-file` / `JEV_API_KEY_FILE`, `--jev-model jev-latest`, `--jev-min-confidence`). Question `choice` `execution_policy` ; aucun header `TypeSafe-Danger-Zone-Long-Context` envoyé par défaut. Conserver le modèle effectivement retourné. Voir [System One](https://docs.typesafe.ai/api/system-one), [Choice](https://docs.typesafe.ai/primitives/choice) et [modèles](https://docs.typesafe.ai/models). |

Aucun moteur Jev ne peut lever un refus impératif, une erreur d'audit ou une restriction tenant/runtime. L'indisponibilité, une réponse malformée ou une confiance insuffisante refuse le lancement. La clé Jev reste strictement distincte des credentials humains et broker et n'est jamais transmise à un worker. En mode hôte (sans `--container-listen`), `--jev-key-file` exige un fichier privé en `0600` (`$AIGUARD_CONFIG/secrets/jev`) appartenant à l'utilisateur effectif. Pour la pile Compose locale, placer la clé brute seule dans `$AIGUARD_CONFIG/secrets/jev` (`0600`), relancer `agentsandbox init --config-dir "$AIGUARD_CONFIG"` pour projeter `mounted-secrets/jev` (`0444`), puis charger explicitement `deploy/docker/compose.jev.example.yaml` sur le projet `agentsandbox` initialisé : sous `--container-listen`, le gateway accepte la projection en lecture seule `/run/secrets/jev` (`0444`) tout en refusant tout fichier modifiable par le groupe ou les autres ([contrat API Jev](api.md#adaptateur-jev-réel-optionnel)).

## Vérifications sur le poste cible

```sh
cargo test --locked
```

Les tests réels moteur (`tests/v1_native_e2e.rs`, `tests/runtime_smoke.rs`, `tests/runtime_confinement.rs`) exigent des images construites, un moteur explicitement sélectionné (rootless recommandé) et sont consignés avec leurs preuves datées dans [VALIDATION.md](engineering/VALIDATION.md) et [TEST_STRATEGY.md](engineering/TEST_STRATEGY.md). Le smoke runtime consomme un banc V1 owned privé ; sa procédure est dans [LOCAL_CLOUD_TESTS.md](engineering/LOCAL_CLOUD_TESTS.md). Les tests unitaires Rust ne remplacent pas les essais de confinement réel sur chaque OS et moteur ciblé.

---

## Annexe historique (supprimé en V1)

> [!NOTE]
> **Historique (supprimé en V1) :** Les parcours ci-dessous concernaient les versions pré-V1 (schémas SQLite 1 à 14, clés techniques partagées `.agentsandbox/secrets/runner` et `viewer`, `--runner-token-file`, `--viewer-token-file`, `agentsandbox run` direct sans broker, `worker-status`, `worker-resume`, `worker-stop`, `export-workspace`, `migrate-control` et `--initialize-supervised-stores`). Ils ont été retirés en V1 native au profit de `human-sources initialize-native`, des comptes opérateurs nominatifs et du broker owned (`broker serve --enforcer-full3-new|--enforcer-full3-existing`).

### Passer du schéma 12 au schéma 13

**Historique (supprimé en V1).** La commande `agentsandbox migrate-control` (cibles 2 à 13) a été supprimée en V1 native. Les bases historiques aux formats 1 à 14 ne sont pas migrées en place vers un Store15/Store16 natif : les conserver archivées en lecture seule pour audit historique et initialiser une nouvelle installation native avec `agentsandbox human-sources initialize-native` ou `agentsandbox up --initialize-new`.

### Suivi de lecture après démarrage acquitté

**Historique (supprimé en V1).** L'ancienne fenêtre de suivi de lecture de 60 secondes (`worker-control-monitor/<session>.json`), le journal direct `sessions/<session>.postprocessing-v1.json` et les commandes directes `run` / `worker-resume` / `worker-stop` / `worker-status` / `export-workspace` sur clé partagée `runner` ont été supprimés en V1. La supervision et la réconciliation passent désormais par le broker permanent owned (`broker status`, `broker recovery-status`, `broker resume`, `broker cancel`, `broker export`, `broker serve --recovery-only`).

### Initialiser un contrôle de supervision neuf

**Historique (supprimé en V1).** L'ancienne option gateway `--initialize-supervised-stores BACKUP_ROOT` (schéma 3 avec `--runner-token-file` et `--viewer-token-file`) a été supprimée en V1 native. Pour initialiser une installation neuve en V1, utiliser `agentsandbox human-sources initialize-native` (ou `agentsandbox up --initialize-new`), puis enregistrer chaque broker owned via `agentsandbox human-sources broker-identity enroll` ([contrôle de fédération](setup/federation-control/README.fr.md)) et démarrer le broker avec `--enforcer-full3-new <role>` ([guide broker](setup/broker/README.fr.md)).
