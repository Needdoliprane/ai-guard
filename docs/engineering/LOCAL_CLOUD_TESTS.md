# Recette trois workers — état et cible

La recette obligatoire sur le poste du mainteneur lance trois vrais workers en parallèle, A1/A2 chez A et B1 chez B, avec contrôle séparé. La preuve de capacité V1 vérifie séparément 100 réservations durables pour un même tenant, sans lancement de conteneurs. [Critères de la recette](TEST_STRATEGY.md)

Observer les trois workers actifs pendant une même période, avec leur identifiant d’exécution, un volume de travail propre et un résultat distinct pour chacun. Arrêter A1 pendant que A2 et B1 poursuivent leur exécution, puis vérifier leurs résultats et la portée des traces côté CLI et dashboard. Conserver les vérifications de rôles, de refus inter-tenant et du relais A1→A2 soumis à autorisation.

## Recette Compose de première installation SQLite V1

Cette recette porte sur une pile de contrôle et un seul moteur. Elle ne lance aucun worker, fournisseur IA ou service SSO. Le gel `be79a9f1` passe la recette séparément sur Docker Desktop ARM64 et Podman rootless ARM64. Le CLI fournit le reçu de lecture et la liaison du Store. La preuve indépendante demande deux captures du volume arrêté et leur lecture par le témoin Rust. [Résultats sur les deux moteurs](VALIDATION.md#29-novembre-2026--installation-et-réouverture-sqlite-sur-docker-et-podman).

### Prévol en lecture seule

Préparer un dossier de traces neuf sous un parent privé existant, un nom de projet `qa-native-<uuid-sans-tirets>` inédit et deux ports loopback libres et distincts. Fixer `QA_CLI` au chemin absolu du binaire construit sur le gel à qualifier et comparer son SHA-256 au reçu du build. Fixer `QA_SOURCE` à la distribution de ce même binaire, `QA_ENGINE_CLI` au programme moteur absolu et `QA_ENGINE_SOCKET` à son endpoint Unix exact. `QA_IMAGE` est l’ID local complet `sha256:` suivi de 64 chiffres hexadécimaux minuscules de l’image de contrôle déjà préparée sur ce moteur. Garder ces entrées et les mêmes ports pour les deux démarrages. Les noms de projet et chemins ci-dessous désignent uniquement les ressources jetables de cette recette.

Sur Docker, les arguments de préparation sont `--runtime docker --runtime-program "$QA_ENGINE_CLI" --runtime-endpoint "$QA_ENGINE_SOCKET"`. Pour les inspections ci-dessous, appeler le moteur avec `--host "$QA_ENGINE_SOCKET"`. Sur Podman, les arguments de préparation sont `--runtime podman --runtime-program "$QA_ENGINE_CLI"`. Avec le même `TMPDIR` que `up`, vérifier que `podman machine inspect` sélectionne la machine par défaut en cours d’exécution ou l’unique machine en cours d’exécution et que son socket hôte correspond à `QA_ENGINE_SOCKET`. Utiliser `--remote --url "$QA_ENGINE_SOCKET"` pour les inspections. Un Podman sans socket de machine résolu reste hors de cette recette épinglée.

Avec le programme et le préfixe retenus, exécuter `image inspect --format '{{.Id}}' "$QA_IMAGE"` et comparer l’ID complet. Inventorier les conteneurs, réseaux et volumes avec `ps --all`, `network ls` et `volume ls`. Vérifier l’absence du projet, de ses labels Compose préexistants et de `${QA_STACK}_audit_data`, puis vérifier que `QA_CONFIG` n’existe pas. Si une entrée, une inspection, un port, la lecture SQLite indépendante ou le lien au gel est indisponible, ambigu ou en collision, arrêter le prévol. Créer le dossier privé de traces seulement après ces contrôles. Vérifier de nouveau les ports avant chaque `up`. Si le moteur refuse ensuite un bind, garder le résultat en échec et préserver les ressources diagnostiquées. Préserver la configuration ancienne. Ne pas lire un `.env` ni copier de credentials existants.

### Commandes et conditions de verdict

Dans l’exemple Docker ci-dessous, `QA_CONFIG` est un chemin neuf sous le dossier de traces. `QA_GATEWAY_PORT` et `QA_DASHBOARD_PORT` sont les ports réservés par la recette. Pour Podman, reprendre le préfixe indiqué ci-dessus et garder les autres arguments. Ajouter `--allow-rootful-runtime` aux deux `up` uniquement si l’exception a été approuvée pour ce moteur.

```sh
set -- --runtime docker --runtime-program "$QA_ENGINE_CLI" \
  --runtime-endpoint "$QA_ENGINE_SOCKET" --source "$QA_SOURCE" \
  --config-dir "$QA_CONFIG" --stack-name "$QA_STACK"

"$QA_CLI" up "$@" --control-image-id "$QA_IMAGE" \
  --gateway-port "$QA_GATEWAY_PORT" --dashboard-port "$QA_DASHBOARD_PORT" \
  --initialize-new --initial-operator-name 'Compose QA operator' \
  --initial-operator-organization 'compose-qa'

"$QA_CLI" human identity --gateway "http://127.0.0.1:$QA_GATEWAY_PORT" \
  --credential-file "$QA_CONFIG/native-local/credential" > "$QA_EVIDENCE/identity-before.json"
```

Vérifier une seule appartenance complète, locale, au tenant `local` dans `compose-qa`, avec `ReadMetadata` et le nom d’opérateur demandé. Sélectionner l’`id` du contexte dans cette réponse. Vérifier aussi l’identité sur le port du dashboard avec ce même fichier de credential. Sur le moteur retenu, relever le seul conteneur `gateway` portant le label Compose du projet, son ID d’image et son montage `/data`. `volume inspect` doit identifier le volume neuf `${QA_STACK}_audit_data` effectivement monté. Dans `$QA_CONFIG/native-local/source.json`, conserver le descripteur de format 15, l’installation, le namespace, l’identité physique du fichier SQLite et l’ancre d’audit. Le contenu du fichier `credential` reste privé.

```sh
"$QA_CLI" human resources --gateway "http://127.0.0.1:$QA_GATEWAY_PORT" \
  --credential-file "$QA_CONFIG/native-local/credential" --context "$QA_CONTEXT" \
  > "$QA_EVIDENCE/resources-before.json"
"$QA_CLI" down "$@"
```

La page doit être vide, complète et porter `read_receipt`. Après `down`, vérifier sur le même moteur l’absence des conteneurs du projet et la présence du même volume avec ses métadonnées de création. Lire l’événement du premier reçu en SQLite selon l’oracle ci-dessous. Ensuite relancer sans `--initialize-new` et sans changer les autres entrées.

```sh
"$QA_CLI" up "$@" --control-image-id "$QA_IMAGE" \
  --gateway-port "$QA_GATEWAY_PORT" --dashboard-port "$QA_DASHBOARD_PORT"
"$QA_CLI" human identity --gateway "http://127.0.0.1:$QA_GATEWAY_PORT" \
  --credential-file "$QA_CONFIG/native-local/credential" > "$QA_EVIDENCE/identity-after.json"
```

Vérifier le même principal, la même portée, le même descripteur et le même volume sur un nouveau conteneur `gateway` issu du même ID d’image. Relever le nouveau contexte depuis `identity-after.json`. Refaire `human resources` avec ce contexte et conserver `resources-after.json`. Arrêter de nouveau le seul projet de recette avec `down`, puis vérifier le volume retenu. Sur un échec, conserver le dossier de traces et les seuls identifiants de cette recette. Aucun `down --volumes`, prune ni retrait par motif.

### Preuve indépendante du reçu

`human resources` renvoie `audit_event_id`, `request_id` et `received_at`. Le mode `owned_sources` ferme `/api/v1/events` et `/api/v1/integrity`. Les vues humaines excluent les événements `control.identity.*`. Un HTTP 200, la présence du descripteur ou deux reçus différents ne permettent donc pas, seuls, de confronter le premier reçu à son événement durable après réouverture. [Filtre des routes owned](../../src/api/human_sources.rs) · [Sélection humaine](../../src/audit/human.rs)

Après chaque `down`, constater sur le même moteur l’arrêt des conteneurs du projet, l’identité du volume et l’absence d’autre monteur. Pour la collecte physique, employer une image utilitaire Debian avec `tar`, disponible et vérifiée par son ID local complet, sur ce même endpoint. Imposer le refus de pull, le réseau coupé, un système racine en lecture seule et le seul volume de recette monté sur `/data` en lecture seule. Ce montage donne au collecteur accès aux fichiers de credentials jetables présents dans le volume. Garder le socket du moteur et tout secret extérieur à cette recette hors du conteneur. Fournir à `tar` les noms exacts `installation/events.sqlite` et, si sa présence a été constatée, `installation/events.sqlite-wal`. Avant extraction, vérifier que l’archive privée contient exactement ces fichiers réguliers. Exclure les fichiers de credentials de l’archive et des sorties. En présence d’un journal de rollback, d’un lien ou d’une erreur d’inspection, suspendre la collecte.

Préparer `$QA_EVIDENCE/$QA_STACK/before` pour le premier arrêt et `after` pour le second. Utiliser des chemins absolus sans lien symbolique, des dossiers privés de mode 0700 et des fichiers réguliers de mode 0600. Dans chaque dossier, placer les deux réponses CLI correspondantes sous `identity.json` et `resources.json`, la copie contemporaine de `$QA_CONFIG/native-local/source.json` sous `source.json` et les fichiers SQLite extraits sous leur seul nom. Conserver les captures hors Git et hors des traces publiques.

Écrire également un `capture.json` par arrêt avec les champs suivants. Relever le nom de volume par inspection du montage et les valeurs numériques `[st_dev, st_ino]` du dossier `/data/installation` et du fichier principal par `stat` sur le volume. Calculer sur ce volume le SHA-256 de chaque fichier présent avant extraction. La chaîne obligatoire `absent` désigne un WAL dont l’absence a été constatée. Chaque fichier SQLite admis par le témoin est borné à 32 Mio.

```json
{
  "volume": "<QA_STACK>_audit_data",
  "parent_dev_ino": [123, 456],
  "main_dev_ino": [123, 789],
  "main_sha256": "<sha256 du fichier principal>",
  "wal_sha256": "absent"
}
```

```sh
AI_GUARD_QA_COMPOSE_SNAPSHOT="$QA_EVIDENCE/$QA_STACK" \
  cargo test --locked --test v1_fresh_owned_gateway compose_snapshot::stopped_volume_receipts \
  -- --exact --ignored --nocapture
```

Le témoin confronte les reçus et les observations fournis avec chaque capture au contenu d’une copie SQLite privée. SQLite peut y reconstruire son index partagé à partir du WAL vérifié. Chaque verdict JSON porte `"evidence_scope":"stopped_volume_snapshot_read"`. En cas de succès, il donne la séquence et le hash de chaque reçu. Un fichier requis manquant donne **BLOCKED**. Une discordance de contenu, d’identité ou de reçu donne **FAIL**. Les deux cas retournent une erreur. Pour établir le verdict du parcours physique, joindre les preuves relevées séparément sur le moteur pour l’image, l’arrêt des conteneurs et le montage du volume. [Témoin des captures Compose](../../tests/v1_fresh_owned_gateway/compose_snapshot.rs) · [Vérification commune du reçu](../../tests/v1_fresh_owned_gateway.rs)

```sql
PRAGMA user_version;
SELECT source_id, anchor_seq, anchor_hash, incarnation_revision
FROM review_authority_meta WHERE singleton = 1;
SELECT seq, hash, id, received_at, kind,
       json_extract(payload, '$.data.request_id'),
       json_extract(payload, '$.data.action'),
       json_extract(payload, '$.data.principal'),
       json_extract(payload, '$.data.membership_id'),
       json_extract(payload, '$.data.membership_revision'),
       json_extract(payload, '$.data.mode'),
       json_extract(payload, '$.data.result_count')
FROM events WHERE id = ?1;
```

Lier `?1` à l’UUID exact du reçu. Exiger une ligne `control.identity.access`, action `resources`, zéro résultat, et la concordance de la requête, de l’heure, du principal et de l’appartenance. Comparer l’identité physique du fichier et l’ancre au descripteur de l’hôte. Le deuxième relevé doit montrer une nouvelle incarnation, retrouver le premier événement avec les mêmes séquence et empreinte et contenir le second reçu à une séquence supérieure. Conserver les identifiants de montage et de fichier, l’ancre et ces deux tuples, sans export intégral de la base. Le verdict **PASS** exige l’ensemble de ces preuves sur le moteur sélectionné. Une erreur observée fait **FAIL**. Sans témoin de lecture, conserver **BLOCKED** pour la preuve durable.

## Rejouer la concurrence sur Docker

Le test opt-in utilise trois projets synthétiques, deux bases tenant et le vrai CLI. Il vérifie le chevauchement des intervalles observés par Docker, les quotas actifs, la fin normale d’A1 pendant qu’A2 et B1 restent actifs, les volumes et exports distincts, les allocations non facturables et les deux chaînes d’audit. Chaque viewer ouvre le détail de ses workers et reçoit HTTP 404 pour les identifiants des workers de l’autre tenant. Les plafonds cumulés des workers sont de 6 vCPU et 3 Gio de RAM, hors contrôle. L’arrêt explicite, le relais et le dashboard font partie de la recette complète et restent à vérifier séparément.

Le gel `434c1400` de la candidate a vérifié les trois workers A1/A2/B1 en parallèle sur Docker Desktop ARM64, avec deux tenants et 20,08 s de chevauchement. A1 s’achève pendant qu’A2 et B1 sont actifs. Les exports, quotas, allocations, chaînes d’audit et refus d’accès aux détails inter-tenant passent. L’arrêt explicite, le relais et le dashboard sous la même charge gardent leurs propres recettes. [Résultats et empreintes](evidence/2026-11-19/functional/native17-and-local-workers.md#trois-workers-a1-a2-et-b1-après-redémarrage)

Fournir le chemin absolu du client Docker, son socket Unix local et l’identifiant SHA-256 complet d’une image QA déjà présente, avec `/bin/sleep`, `/bin/tar` et le profil de worker. Le compte courant doit être reconnu par le prévol de contrôle. Sur un moteur rootful approuvé, ajouter `AGENTSANDBOX_TEST_ALLOW_ROOTFUL=1` à l’environnement du test.

Sélectionner une image QA locale par son SHA-256 complet. Elle fournit `/bin/sleep` et `/bin/tar`. Le répertoire `/workspace` existe dans l’image et appartient à `1000:1000`, comme dans le Dockerfile worker. Le volume neuf hérite de ce répertoire à l’import. Dans l’image de contrôle testée, `tar` a reçu un refus d’écriture en UID 1000. L’image QA préparée sans réseau à partir de Debian local a passé l’extraction sur un volume neuf.

```sh
AGENTSANDBOX_TEST_RUNTIME=docker \
AGENTSANDBOX_TEST_RUNTIME_PROGRAM="$QA_DOCKER_BIN" \
AGENTSANDBOX_TEST_RUNTIME_ENDPOINT="$QA_DOCKER_UNIX_ENDPOINT" \
AGENTSANDBOX_TEST_IMAGE="$QA_WORKER_IMAGE_ID" \
  cargo test --locked --offline --test runtime_user_journey \
  real_cli_runs_three_independent_workers_across_two_tenants \
  -- --ignored --exact --nocapture
```

Le test affiche son verdict et conserve ses dossiers privés après le prévol. `BLOCKED` au stade `doctor` indique que la recette n’a démarré aucun worker. Un essai sans moteur est exclu des preuves de concurrence.

Sur Docker Desktop rootful approuvé, fournir `AGENTSANDBOX_TEST_ALLOW_ROOTFUL=1` au processus de test. Les workers de la recette utilisent le profil strict et le réseau coupé.

### Vérifier l’arrêt explicite d’A1 par le CLI

Avec les mêmes variables moteur, sélectionner `real_cli_explicit_stop_releases_only_a1_across_two_tenants` et laisser les variables Chromium absentes. Le test attend les quotas 2/1, le démarrage audité d’A1 et l’epoch ouvert du moniteur de cette tentative. Il appelle une seule fois `worker-stop` et rapproche son reçu de l’événement durable de contrôle. Le même conteneur doit sortir avant l’échéance et avant la fin naturelle prévue. A2 et B1 gardent leur quota et finissent normalement. Les trois exports, les allocations et les audits restent vérifiés.

Pour isoler un refus `account_home_unavailable`, lancer le diagnostic passif avec le même compte que la recette. Le répertoire `no-config` doit être absent dans le dossier de diagnostic neuf.

```sh
qa_account_probe=$(mktemp -d)
target/debug/ai-guard-diagnose --json --runtime docker \
  --runtime-program "$QA_DOCKER_BIN" --config-dir "$qa_account_probe/no-config"
```

Avec ce refus, le compagnon rend le code de sortie 3. Il indique `engine.program_refused` avec la raison `account_home_unavailable`, puis `engine.state_not_checked`. La commande lit l’autorité du compte et du programme sans démarrer Docker. Refaire le même diagnostic dans une session de connexion du même compte permet de distinguer un écart du contexte de lancement d’un compte indisponible dans les deux sessions.

Après le prévol, le test imprime le chemin du dossier privé retenu. Il conserve les trois configurations et exports. La réussite exige que le CLI et le registre confirment le retrait des conteneurs. Les volumes de travail sont conservés pour l’export. En cas d’interruption, reprendre uniquement les sessions et ressources identifiées dans ce dossier, avec la même autorité moteur et l’origine gateway enregistrée. [Réconciliation et rétention](../operations.md#consulter-arrêter-et-reprendre-un-worker)

### Vérifier le dashboard des trois workers dans Chromium

Dans `front`, exécuter `npm ci` puis `npm run build` avec le Node du dépôt. Faire pointer `QA_FRONT_DIR` vers le dossier `front/dist` de ce même checkout. Fournir le programme Node absolu, le dossier `node_modules` contenant Playwright et le programme Chromium absolu. L’installation de Playwright et Chromium est distincte de celle du bundle. Ajouter ces variables à l’environnement de la recette Docker. Le conducteur utilise le sandbox natif de Chromium et la garde Playwright vers le dashboard loopback. Sur macOS, un profil de processus supplémentaire peut bloquer l’IPC ou l’initialisation du sandbox natif.

```sh
export AGENTSANDBOX_TEST_BROWSER_DIST="$QA_FRONT_DIR"
export AGENTSANDBOX_TEST_BROWSER_NODE="$QA_NODE"
export CODEX_PRIMARY_RUNTIME_NODE_MODULES="$QA_PLAYWRIGHT_MODULES"
export PLAYWRIGHT_CHROMIUM_EXECUTABLE="$QA_CHROMIUM"
```

Le conducteur `front/tests/browser_runtime_journey.mjs` démarre après la fin des workers, avec le même gateway. Il vérifie les deux vues tenant, trois refus 404, les quotas, les allocations et la correspondance de six événements avec les reçus CLI. Le test conserve le verdict `browser` et écrit le HTML et le PNG masqués en cas d’échec sur une page authentifiée. La fenêtre de chevauchement réelle reste contrôlée par le harnais Rust.

Pour vérifier aussi ce que Chromium affiche pendant le chevauchement, rejouer la même recette en mode distinct avec `AGENTSANDBOX_TEST_BROWSER_LIVE=1`. Le navigateur prépare deux vues privées avant la soumission. Au signal du harnais Rust, il relie l’horodatage du registre rendu à une seule réponse complète du bon tenant. Il vérifie les lignes A1/A2 et B1, leur session, leur état et leur quota. Si une ligne requiert de défiler, il fait défiler la page puis vérifie à nouveau la date et la visibilité réelle des champs. Toute relecture lors de la mesure demande une nouvelle observation dans le délai prévu. Une seule inspection Docker après le rendu confirme les trois conteneurs encore actifs et leur continuité avec les observations finales. Après l’inspection positive, les deux viewers se déconnectent dans leur page. Le test vérifie le retour au formulaire vierge, le retrait des données et l’annulation du flux de chacun. Les déconnexions et la fermeture du navigateur doivent rendre leur verdict dans les 15 secondes. Un échec sur la page authentifiée conserve le HTML assaini si la capture est disponible. Pour les reçus, les allocations et les refus 404 dans Chromium, utiliser le mode terminal du paragraphe précédent.

## Rejouer la concurrence sur Podman

Utiliser le client Podman absolu, le socket Unix sélectionné et le digest complet d’une image QA locale fournissant `/bin/sleep` et `/bin/tar`. Choisir `QA_PODMAN_MODE=rootless` ou `QA_PODMAN_MODE=rootful` selon le moteur. Pour le moteur rootful approuvé, ajouter `AGENTSANDBOX_TEST_ALLOW_ROOTFUL=1`.

```sh
AGENTSANDBOX_TEST_RUNTIME=podman \
AGENTSANDBOX_TEST_PODMAN_MODE="$QA_PODMAN_MODE" \
AGENTSANDBOX_TEST_RUNTIME_PROGRAM="$QA_PODMAN_BIN" \
AGENTSANDBOX_TEST_RUNTIME_ENDPOINT="$QA_PODMAN_ENDPOINT" \
AGENTSANDBOX_TEST_IMAGE="$QA_WORKER_IMAGE_ID" \
  cargo test --locked --offline --test runtime_user_journey \
  real_cli_runs_three_independent_workers_across_two_tenants \
  -- --ignored --exact --nocapture
```

Le prévol vérifie le mode attesté et le digest sur le socket exact. Le parcours CLI vérifie le chevauchement, la libération de quota, les refus inter-tenant, les allocations et les exports liés aux trois workers.

Pour vérifier aussi le dashboard après la fin des workers, ajouter les [quatre variables Chromium](#vérifier-le-dashboard-des-trois-workers-dans-chromium) à la commande Podman. Le navigateur vérifie le runtime `podman` dans le détail de chaque worker et le rapproche des allocations et des inspections enregistrées. Le rapport `browser` conserve le runtime et le verdict. Laisser `AGENTSANDBOX_TEST_BROWSER_LIVE` absente pour cette recette.

Pour la recette en direct, sélectionner `QA_PODMAN_MODE=rootless`, ajouter les mêmes variables Chromium et lancer la commande avec `AGENTSANDBOX_TEST_BROWSER_LIVE=1`. Après le rendu des deux vues tenant, le harnais inspecte ensemble les trois identifiants Podman affichés et rapproche leurs démarrages du registre terminal. Il vérifie les deux déconnexions et la fermeture des flux. Une exécution en mode rootful est refusée avant la création de la fixture live.

## Rejouer un worker Podman avec audit et export

Sur macOS, le conducteur autonome lance une seule commande `/usr/bin/id` via le vrai CLI, avec une échéance de 30 s et le réseau `none`. Il prépare son propre gateway loopback et sa source synthétique. Utiliser Python 3.11 ou ultérieur, un CLI déjà compilé avec son empreinte, un socket Unix explicite et l’identifiant complet d’une image locale en `1000:1000`. Choisir une destination absolue encore inexistante.

```sh
python3 -B tests/e2e/run_one_podman_cli.py \
  --cli "$QA_BIN" --cli-sha256 "$QA_CLI_SHA256" \
  --policy "$PWD/policies/default.json" --podman "$QA_PODMAN_BIN" \
  --endpoint "$QA_PODMAN_ENDPOINT" --image "$QA_WORKER_IMAGE_ID" \
  --output "$QA_OUTPUT"
```

Ajouter `--allow-rootful` pour le seul moteur rootful approuvé. Le conducteur rattache le départ audité, le terminal, l’allocation, l’export et le retrait du conteneur à la même session. Il conserve les codes du CLI et les rapports privés dans `QA_OUTPUT`. Un export qui réussit après reprise conserve le verdict de la soumission initiale.

### Runtime smoke via le broker V1 owned

Le test `runtime_smoke::real_owned_broker_execution_denial_and_export` utilise le CLI public V1 `broker execute-launch/status/result/export`. Il consomme un banc privé déjà provisionné avec une opération autorisée et une opération refusée ; le broker config, les cibles, le gateway owned et leurs credentials restent dans ce banc. L’opération autorisée doit écrire `worker-uid.txt` contenant `1000`, `exported-by-worker.txt` et `filtered-copy.txt` contenant `source .env was not copied` dans `/workspace`. La cible refusée doit correspondre à une décision de politique `deny` préparée. Préparer une source neuve avec `original.txt` et `.env`, ainsi qu’un répertoire d’export neuf. Le moteur sélectionné peut servir à d’autres tests simultanés : les assertions runtime sont limitées à l’UUID de session refusée.

Avec les chemins privés du banc déjà compilé et le moteur explicitement sélectionné :

```sh
AGENTSANDBOX_TEST_BROKER_CONFIG="$QA_BROKER_CONFIG" \
AGENTSANDBOX_TEST_BROKER_PROFILE=local \
AGENTSANDBOX_TEST_ALLOWED_LAUNCH_OPERATION_ID="$QA_ALLOWED_LAUNCH_OPERATION_ID" \
AGENTSANDBOX_TEST_DENIED_LAUNCH_OPERATION_ID="$QA_DENIED_LAUNCH_OPERATION_ID" \
AGENTSANDBOX_TEST_SOURCE="$QA_SOURCE" \
AGENTSANDBOX_TEST_EXPORT_ROOT="$QA_EXPORT_ROOT" \
  cargo test --locked --offline -j1 --test runtime_smoke \
  real_owned_broker_execution_denial_and_export -- --ignored --exact --nocapture
```

Par défaut, le test utilise le `agentsandbox` associé par Cargo à l’intégration. Pour qualifier un exécutable release déjà compilé, ajouter `AGENTSANDBOX_TEST_CLI="$QA_AGENTSANDBOX_BIN"` et `AGENTSANDBOX_TEST_CLI_SHA256="$QA_AGENTSANDBOX_SHA256"`; son SHA-256 est vérifié une fois avant le premier appel. Le processus enfant reçoit le `PATH` déjà fourni au test runner, ainsi que `HOME` et `TMPDIR` privés sous le banc.

Le test ne lit que les métadonnées du `.env` privé, récupère les identifiants de session par le contrôle owned, filtre les conteneurs par `agentsandbox.session` et les volumes par les labels `agentsandbox.namespace` + `agentsandbox.authority` du banc. Les changements d’autres autorités sur le daemon ne sont pas inclus dans cet oracle. Il vérifie le refus de décision durable, l’absence de worker/quota et de ressources runtime pour la session refusée et l’autorité du test, l’exécution terminale, l’UID exporté, le nombre exact de quatre fichiers, l’exclusion de `.env` et l’intégrité de la source. Il ne couvre pas l’ancien endpoint `runner`, les API historiques `worker_status/resume_worker`, la réconciliation d’usage, ni la capture/redaction de credential ; ces capacités nécessitent leurs tests V1 dédiés et ne sont pas inférées de ce smoke. Aucun fournisseur n’est appelé. Pour Podman natif Linux/FreeBSD, la configuration peut employer `runtime_endpoint=local`; ailleurs, sélectionner un socket Unix explicite.

L'historique des recettes multi-workers antérieures citait des commandes et fonctions absentes du checkout courant ; les seules recettes exécutables sont celles référencées ici et dans [tests/e2e/README.md](../../tests/e2e/README.md). Les tests `tenant_api`, `tenant_storage` et `gateway_tenancy` couvrent l'identité/base d'audit A/B ; ils ne lancent pas de worker. Le smoke runtime passe désormais par le broker V1 owned ; les scénarios réels plus complets restent dans `tests/v1_native_e2e.rs`.

Le registre, les quotas, le ledger d'allocation non facturable et le dashboard partagé existent désormais ; leurs preuves logicielles et parcours moteur ciblés sont dans [CURRENT_STATE.md](CURRENT_STATE.md). Les contrats HTTP/SQLite d'identité worker et de relais dirigé, grants, ACK et révocation ont aussi leurs preuves logicielles, détaillées dans les guides workloads [EN](../setup/workloads/README.md)/[FR](../setup/workloads/README.fr.md). Ils ne constituent pas la recette complète à trois workers : le handoff, le canal depuis les conteneurs sans réseau, le déploiement de cette recette et ses douze critères réels, dont la visibilité dashboard, restent ouverts. Les observations de workers construites par les fixtures sont déclarées, pas des inspections moteur. Chaque scénario réel conserve son moteur, version, OS/architecture, mode rootless/rootful, image/digest, commandes, observations, erreurs et volumes de preuve. Aucun volume existant n'est supprimé pour faire passer la recette.

Docker, Podman et Kubernetes ont des qualifications séparées. Un daemon absent bloque seulement la preuve correspondante. Une configuration cloud ou une fixture ne prouve pas le lancement d'un pod ni l'application d'une politique réseau.
