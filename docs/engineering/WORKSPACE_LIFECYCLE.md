# Cycle de vie des branches, worktrees et caches

Tenir les affectations, preuves d'intégration et opérations de fermeture dans le [registre des travaux](WORK_TRACKING.md). Cette procédure s'applique à la création, à la reprise, à l'intégration et à la fermeture d'une branche de travail ou d'un worktree, et avant toute purge de cache. Un checkout secondaire n'est pas une archive.

## Ouvrir et exploiter une ressource

1. Relever l'état Git et les worktrees existants avec `git worktree list --porcelain`. Inscrire le lot, son propriétaire, son objectif, son périmètre, la branche et son commit de base, le worktree, la destination d'intégration, la cible de compilation et les emplacements des preuves et caches. Réutiliser une ressource disponible et compatible quand elle suffit ; sinon créer une isolation aux noms explicites. Préserver le checkout principal et les travaux de l'utilisateur.
2. À la reprise, inventorier les worktrees, leurs cibles et les caches temporaires connus. Mesurer l'espace occupé et rapprocher les consommateurs des chemins. Sur APFS, une somme par chemin peut compter plusieurs fois des blocs clonés. Relever aussi l’espace libre avant et après une purge.
3. Des lots concurrents utilisent chacun leur propre `build.build-dir` et leur propre `target`, avec créneaux de compilation et espace disque bornés : un build-dir partagé sérialise les builds et fait s'écraser des exécutables de test de sources différentes sous le même nom. Des worktrees compatibles utilisés l'un après l'autre peuvent garder le cache commun d'intermédiaires, par plateforme et version de Cargo, chaque checkout gardant son `target` pour les sorties finales. Pour une autre toolchain, régler `CARGO_BUILD_BUILD_DIR` sur la cible correspondante. Attribuer un seul producteur à un build de preuve. Localiser l'exécutable probant avec `--message-format=json` et le copier avec son SHA-256 hors du cache avant exécution, purge ou réemploi. Enregistrer aussi le commit, l'arbre, le profil et les fonctionnalités Cargo. Préserver les fichiers d’un processus, d’un gardien ou d’un rejeu en cours. [Complément du 29 novembre](DECISIONS.md#29-novembre-2026--complément-de-coordination)
4. À un changement de propriétaire, une suspension ou un abandon, relever le dernier commit, les modifications locales et les usages encore actifs. Noter la reprise ou la décision de conservation attendue. Vérifier ces faits à la reprise d'une session. Une date ancienne déclenche une vérification.

## Établir l'intégration et préparer la fermeture

1. Inscrire la branche de destination et son commit d'intégration. Vérifier la présence du travail sur cette destination et ses tests pertinents. Pour une fusion conservant l'historique, établir l'ascendance du commit source exact. Pour un squash ou un rebase, rapprocher les changements attendus des commits d'intégration et expliquer les différences. Conserver dans un bundle Git vérifié, hors du worktree, les commits source qui deviendraient inaccessibles.
2. Examiner séparément les modifications suivies, indexées, non suivies et ignorées. Confirmer l'intégration ou la conservation vérifiée de chaque élément utile. Préserver les preuves et commandes de rejeu, la configuration privée, les credentials et certificats, les données persistantes et les binaires encore nécessaires. Vérifier leur accès et leurs empreintes selon leur nature. Pour chaque preuve à garder, inscrire l'identifiant ou le chemin et l'empreinte de son archive durable, hors du worktree et des caches purgeables. Indiquer comment le prochain propriétaire pourra y accéder, avec les droits existants si la preuve est privée.
3. Affecter la fermeture à un seul responsable. Rapprocher le worktree et ses chemins de compilation des agents, sessions, processus, configurations et dépendances qui les utilisent. Préserver le checkout principal, les références pérennes et les ressources actives. Une dépendance, une preuve manquante ou une incertitude impose une ligne de clôture avec propriétaire et condition de reprise.

Sur macOS, lire les enregistrements de `lsof` pour le chemin vérifié. Un descripteur affiché atteste un usage même si la commande retourne une erreur. Après un délai de test, vérifier aussi ses descendants et l’identité de son groupe de processus avant la fermeture.

Pour un lot abandonné avant intégration, consigner la décision du mainteneur et conserver les commits et changements locaux dans une archive vérifiée avant toute fermeture autorisée. Inscrire l'adresse de l'archive et la procédure de reprise dans le registre.

## Fermer les ressources intégrées

La clôture impose le retrait de la branche de travail et du worktree secondaire intégrés, une fois les vérifications de conservation, d'intégration et d'usage satisfaites. Aucune fermeture n'emploie `--force`, `reset` ou `clean` pour masquer des données ou des changements non intégrés : traiter d'abord leur conservation et leur intégration ; les seules suppressions forcées admises sont celles du point 2, sur la référence exacte et après preuve d'intégration. Ne supprimer ni le checkout principal, ni un worktree de contrôle actif, ni une référence pérenne. Le binaire d'un gardien actif et ses ancres ne sont pas jetables. Supprimer un worktree n'autorise ni la suppression d'un volume ni l'arrêt d'une ressource non attribuée au lot.

Le responsable revalide les références et les consommateurs juste avant chaque suppression. Si l'état a changé, il reprend les vérifications du périmètre concerné.

1. Supprimer le worktree secondaire intégré avec `git worktree remove <chemin>`. Traiter tout refus de Git à partir des fichiers et usages observés. Pour les métadonnées de worktrees déjà absents, exécuter `git worktree prune --dry-run --verbose` juste avant la purge avec la même configuration et le même filtre d'expiration. La purge exige une liste entièrement vérifiée et dans le périmètre convenu.
2. Supprimer la branche de travail intégrée avec `git branch -d <branche>` une fois ses worktrees fermés. Si un squash ou un rebase empêche la suppression ordinaire, conserver la preuve d'intégration et vérifier le bundle, l'absence de checkout et l'autorisation applicable avant `git branch -D <branche>` sur cette seule référence. Pour supprimer une branche distante, obtenir l'autorisation du mainteneur pour le dépôt et la référence exacts. Conditionner la suppression sur le serveur au SHA vérifié avec `--force-with-lease=refs/heads/<branche>:<sha>` et vérifier la disparition de cette référence. Préserver une référence qui a avancé, les branches pérennes et les tags de release.
3. Purger les caches historiques régénérables devenus inutiles. Identifier le chemin ou l'identifiant exact, sa provenance, ses consommateurs et la commande de régénération. Utiliser la commande ciblée de l'outil sur la ressource vérifiée. Préserver les caches partagés actifs, les preuves, les volumes et les données persistantes. Mesurer le gain disque sur le même volume avant et après la purge et indiquer le gain observé séparément de la taille logique des fichiers.
4. Revérifier les références et le chemin de chaque ressource retirée. Enregistrer la date, les références d'intégration et d'archive, les suppressions confirmées, les éléments conservés et l'espace réellement récupéré. Le lot atteint l'état clôturé après retrait de ses ressources de travail intégrées. Un retrait restant garde le lot en clôture, avec son action, son motif et son propriétaire dans le registre, sans annoncer le cycle terminé.

## Purge locale Cargo sur macOS

Le [programme Rust autonome](../../tools/cargo-cache/purge-rust-cache.rs) traite des lots explicites. Depuis la racine d’un checkout, compiler l’outil sous le répertoire Git commun. Il déduit le dépôt du chemin physique de l’exécutable.

```sh
git_common=$(git rev-parse --path-format=absolute --git-common-dir)
outil="$git_common/cache-tools/versioned-cargo-cache/purge-rust-cache"
mkdir -p -m 700 "${outil%/*}"
rustc +1.99.1 --edition=2024 -D warnings tools/cargo-cache/purge-rust-cache.rs -o "$outil"
```

L’outil exige un cache d’intermédiaires commun configuré. Créer un répertoire sous `.git/cargo-cache/` par version de Cargo et plateforme. Dans le checkout principal, déclarer le chemin physique absolu du cache dans la configuration locale `.cargo/config.toml`. Un worktree externe qui partage ce cache doit fournir la même configuration. Chaque checkout garde ses sorties finales dans son propre `target` par défaut.

```toml
[build]
build-dir = "/chemin/physique/ai-guard/.git/cargo-cache/1.99.1-aarch64-apple-darwin"
```

### Intermédiaires du cache commun

Utiliser `--shared-build` pour purger uniquement les intermédiaires du cache commun. `cargo clean` peut aussi sélectionner le `target` final du manifeste Cargo et les preuves qu’il contient, y compris en mode `--dry-run`.

Réserver ce cache aux intermédiaires Cargo. Dans `RACINES.tsv`, inscrire le chemin physique absolu de chaque `build-dir` déclaré dans la configuration locale du principal ou d’un worktree enregistré, une tabulation puis son inode obtenu avec `stat -f '%i'`. Les chemins doivent désigner des répertoires physiques directement sous le `cargo-cache` du Git commun et porter le marqueur `CACHEDIR.TAG` de Cargo. Conserver les preuves de qualification hors du cache. Dans `PROTEGES.txt`, inscrire exhaustivement les fichiers et répertoires à conserver et leurs destinations de restauration, à raison d’un chemin absolu par ligne.

Le mode protège les `target` par défaut, les `target-dir` absolus déclarés dans les configurations vérifiées et les valeurs absolues des variables `CARGO_TARGET_DIR` et `CARGO_BUILD_TARGET_DIR`. Il examine `.cargo/config` ou `.cargo/config.toml` à la racine des worktrees et dans leurs ancêtres. Il examine aussi la configuration sous `CARGO_HOME` ou, par défaut, `~/.cargo`. Il accepte les fichiers vides ou contenant uniquement une section `[build]`, des commentaires et les clés `build-dir` ou `target-dir` sous forme de chemins absolus entre guillemets doubles. Les inclusions, chemins relatifs et autres formes sans cible finale vérifiable entraînent un refus. Pour les invocations historiques avec `--target-dir`, `--config` ou une configuration propre à un sous-répertoire, ajouter à `PROTEGES.txt` les chemins qui recoupent le cache. [Hiérarchie de configuration Cargo](https://doc.rust-lang.org/cargo/reference/config.html#hierarchical-structure)

Garder les configurations, les listes et les chemins sélectionnés stables du plan à la fin de l’application. Pendant cette période, suspendre les opérations qui accèdent au lot sans prendre les verrous, y compris les lecteurs des harnais conservés dans le `build-dir` et `cargo clean`.

```sh
"$outil" plan --shared-build RACINES.tsv PROTEGES.txt
```

Vérifier les chemins et inodes affichés. La sélection parcourt exclusivement `deps`, `build`, `.fingerprint`, `incremental` et `examples` sous les profils natifs `debug` et `release`. Le mode refuse les fichiers directs et les racines du lot qui correspondent à un `target` final ou à un cache non déclaré. La présence d’un worktree ne bloque pas la purge. Le plan exige un verrou de compilation Cargo dans chaque profil et vérifie l’absence de consommateur ouvert. L’application recalcule le plan sous les verrous et valide les racines, les consommateurs, l’identité des profils et celle des verrous nommés avant le retrait.

```sh
"$outil" apply --shared-build RACINES.tsv PROTEGES.txt
```

Relancer le plan avec les mêmes listes et relever le delta d’espace libre du volume. Les intermédiaires sélectionnés sont recréés au prochain build Cargo avec la même toolchain et le même `build-dir`.

### Cibles historiques et cibles de worktrees

Pour ces deux modes, conserver la configuration locale à deux lignes `[build]` et `build-dir`, avec le chemin physique absolu du cache.

Sélectionner les cibles régénérables dont les consommateurs sont libérés. Inscrire dans `RACINES.tsv` le chemin physique absolu de chaque `target`, une tabulation puis son inode décimal obtenu avec `stat -f '%i'`. `PROTEGES.txt` contient un chemin physique absolu de preuve ou de restauration par ligne, y compris lorsque la destination future est absente. La purge récursive se limite à `deps`, `build`, `.fingerprint`, `incremental` et `examples` sous `debug` ou `release`. Pour autoriser aussi des fichiers directement sous ces deux profils, ajouter une liste de leurs chemins absolus en dernier argument. Garder les listes hors des répertoires nettoyés.

```sh
"$outil" plan --worktree-targets RACINES.tsv PROTEGES.txt
```

Examiner le plan en lecture seule avant de lancer l’application. `--worktree-targets` exige un `target` ignoré sous un worktree Git enregistré, sur le même volume que le dépôt et portant le marqueur `CACHEDIR.TAG` de Cargo. L’application prend les verrous Cargo, contrôle les consommateurs et préserve les liens, le cache d’intermédiaires et les chemins protégés. Exécuter des lots aux racines physiques disjointes.

```sh
"$outil" apply --worktree-targets RACINES.tsv PROTEGES.txt
```

Relancer la commande `plan` avec les mêmes listes et relever le delta d’espace libre sur le volume partagé.

Pour des caches historiques du projet sous `/private/tmp/ag-v1-*/target` ou `/private/tmp/ai-guard-v1-session-cargo.*/target`, suivre les mêmes étapes en omettant `--worktree-targets`. L’outil vérifie les configurations Cargo déclarées des worktrees enregistrés et protège les destinations physiques du cache partagé.

## Garantie de non-perte avant toute fermeture (consigne mainteneur du 25 novembre 2026)

« Avant de clôturer / supprimer une branche, tu dois être en mesure de garantir
qu'on ne perd aucune information. » Cette consigne prime sur toute procédure de
nettoyage. Une fermeture sans garantie complète reste ouverte.

Avant toute suppression de branche, vérifier et consigner :

1. **Preuve d'intégration** : ascendance du commit exact vers la destination,
   ou équivalence de patch (`git cherry` sans commit unique), ou rapprochement
   blob à blob documenté. Un squash/rebase exige le rapprochement des changements
   attendus et l'explication des différences.
2. **Conservation des commits exacts** : les commits restent accessibles par une
   référence pérenne conservée (destination, tag, référence distante) OU un
   bundle Git vérifié créé **avant** la suppression. Pour des commits sans
   référence nommée, créer des références d'archive (`refs/archive/…`) puis
   bundler ces références ; un bundle de SHA nus est refusé par Git. Conserver
   l'empreinte SHA-256 du bundle et le nombre de têtes vérifiées.
3. **Absence de consommateur** : aucun checkout actif, processus, gardien ou
   configuration n'utilise la référence ou son binaire.

Avant toute suppression de worktree, vérifier et consigner en plus :

4. **Fichiers suivis et non suivis** : propres, ou préservés avant suppression
   (commit de snapshot, bundle ou copie vérifiée hors du worktree).
5. **Fichiers ignorés inventoriés pièce par pièce** (`find`, pas seulement le
   statut Git agrégé) : preuves, reçus, configurations privées, credentials et
   certificats archivés hors du worktree avec empreintes ; seuls des caches
   régénérables identifiés sont abandonnés. Examiner explicitement les preuves
   embarquées dans les caches (ex. `target/qa-evidence`) et les répertoires
   `.claude/` locaux avant tout retrait.
6. **Processus actifs** : aucun processus n'utilise le chemin, le cache de
   compilation ou les binaires du worktree.

Chaque fermeture consigne dans le registre : date, références source et
d'intégration, empreintes des bundles et archives, éléments conservés, espace
récupéré mesuré. Une incertitude résiduelle se déclare explicitement et garde la
clôture ouverte ; elle ne se présume pas résolue.
