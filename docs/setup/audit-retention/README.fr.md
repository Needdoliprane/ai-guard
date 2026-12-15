# Rétention de l’audit

[English](README.md) · [Français](README.fr.md) · [Index de configuration](../README.fr.md)

Ce guide décrit la commande de maintenance hors ligne `agentsandbox audit-retention`. Elle archive un préfixe clos de la chaîne d’audit d’un tenant dans un **nouveau** répertoire privé, vérifie cette archive, puis libère de la capacité dans la base vivante **sans rompre la chaîne** : la base vivante et ses archives se vérifient ensemble, de bout en bout. Les fichiers exacts sont décrits dans la [référence des formats](FORMATS.fr.md). Ce guide est un contrat ; l’état d’implémentation et ses preuves sont suivis dans l’[ingénierie](../../engineering/CURRENT_STATE.md).

## Déploiements couverts

| Déploiement | Ce que fournit ce guide | Preuve exécutée |
|---|---|---|
| Base SQLite native V1 d’un tenant au format 15, créée neuve et ouverte par ses sources possédées, sur des chemins hôte du compte de contrôle | `plan`, `apply`, `verify` et `export` avec les [options des sources possédées](#base-native-v1-dun-tenant). La rétention est intégrée au format 15 dès la création de la base (la sous-commande historique `install` est retirée en V1) | Tests logiciels uniquement (voir l’ingénierie) ; pas une qualification à l’exécution |
| Base SQLite native au format 16 | `audit-backup create`, `audit-backup verify` et `audit-retention plan` sur une base possédée préconfigurée. L’initialiseur standard crée le format 15. | Sauvegarde vérifiée avec des reçus Guard historiques et nouveaux. Le test `store16_audit_backup_creates_verifies_and_detects_tampering` contrôle aussi la sauvegarde. Sur une base contenant uniquement des événements récents, `plan` a renvoyé le code de sortie `2`, `nothing_to_reclaim` et `eligible_through_seq=0`. |
| Base SQLite au format 13 (`--data`) | Toutes les commandes ci-dessous, par le chemin historique. La V1 ne crée aucune base au format 13 ; ce chemin part avec le retrait du Legacy | Tests logiciels sur macOS ARM64 uniquement (voir l’ingénierie) |
| Base SQLite au format 14 | **Non servie** : le format 14 sort du produit | `NOT_APPLICABLE` |
| Base MySQL d’un tenant (mot de passe, ou mot de passe et mTLS) | **Pas encore servie** : la parité est un lot distinct encore ouvert | `NOT_RUN` |
| Installation Compose dont la base est dans le volume `audit_data` | Un CLI hôte ne peut pas ouvrir ce volume ; aucune procédure de conteneur ponctuel n’est encore fournie | `NOT_RUN` |

Rien ici ne tourne comme service, ne contacte un réseau ni ne supprime une archive.

## Pourquoi la rétention est nécessaire

Une base de tenant accepte au plus `--max-events` événements (100 000 par défaut ; au plus 1 000 000) et `--audit-max-bytes` de charges utiles (256 Mio par défaut ; une base SQLite peut aller jusqu’à 2 Gio, au prix d’une ouverture plus longue, puisque chaque ouverture vérifie toute la base, environ 14 s par tenant à 2 Gio dans une mesure locale en build release, et de la [limite d’epoch après une modification externe](../local/README.fr.md#taille-du-store-durée-douverture-et-epoch-owned) ; MySQL reste à 256 Mio). Une fois ce budget épuisé, tout ajout est refusé : les lancements et les événements de contrôle s’arrêtent jusqu’à l’intervention d’un opérateur. La rétention est cette intervention. Elle retire de la base vivante d’anciens événements **feuilles** après les avoir archivés ; rien n’est jamais perdu silencieusement.

## Ce qui est récupéré, et ce qui reste toujours

| Classe d’événement | Exemples | Récupéré ? |
|---|---|---|
| `ordinary` | faits du collecteur et du runner : `command.*`, `runtime.*`, `workspace.*`, `observer.coverage`, `agent.*`, `file.*`, sorties des fournisseurs | Oui, si la politique liste `ordinary` |
| `human_read` | l’audit de chaque lecture humaine : `control.identity.access`, `control.identity.brokers.access`, `control.identity.workers.access` | Oui, si la politique liste `human_read` |
| `workload_read` | le reçu de chaque lecture du relais worker : `control.relay.read` | Oui, si la politique liste `workload_read` |
| Structurel | tout événement `control.*` autre que les quatre ci-dessus, `security.decision`, `worker.*`, `usage.allocation`, faits de retrait des brokers, faits du canal de relais | **Jamais** : des projections les référencent et la base les rejoue à chaque démarrage |

Dans une plage récupérée, la base vivante conserve aussi :

- la **borne** : le dernier événement de chaque segment, pour que la chaîne vivante reprenne depuis un hash connu ;
- la **première mention** de chaque session, agent, sandbox et projet : l’événement dont une attribution d’identité a besoin pour prouver que la ressource existe ;
- chaque **position d’un point de contrôle signé** des répertoires passés avec `--checkpoint-dir`, pour que les [points de contrôle signés](../audit-signatures/README.fr.md) continuent de comparer la base à chaque position signée.

La base vivante garde aussi les **décisions, observations et autorisations egress** pour que le broker retrouve les reçus d’origine. Les nouveaux plans enregistrent ces positions dans `kept_positions`. Choisir un segment plus court si le total des positions à conserver dépasse la limite de 4 096.

Les événements du cycle de vie des workers sont structurels. Dans les bases mesurées pendant le développement, ils représentaient la majorité des octets. La récupération des événements des workers clos est un lot distinct encore ouvert : d’ici là, la rétention repousse l’épuisement de la capacité sans supprimer la croissance due aux cycles de vie des workers.

## Ce que la base vivante enregistre

- **Le marqueur de capacité** `control.audit_retention.genesis`. Une base native V1 l’enregistre, avec la table du registre, dans sa transaction de création. Une base au format 13 le reçoit une fois par `install`.
- **Un événement `control.audit_retention.applied` par segment**, dans la chaîne elle-même. Il désigne l’archive (`archive_id`, SHA-256 de son manifeste et de ses événements), la plage, le hash de borne, les nombres et octets récupérés par classe, et le segment précédent. Les points de contrôle signés pris ensuite signent donc aussi l’enregistrement de rétention.
- **La table de registre** `audit_retention_segments`, comparée à ces événements à chaque démarrage.
- **Un instantané** des vues historiques du dashboard (agents, sandboxes, compteurs de synthèse) à chaque borne, pour que ces vues continuent de montrer l’historique complet.

Le numéro de format de la base ne change pas. Un binaire antérieur à la rétention refuse une base qui la porte.

## Politique

Il n’existe aucune politique implicite. Créer un fichier privé (`0600`, au plus 16 Kio) :

```json
{"version":1,"min_age_seconds":2592000,"keep_recent_events":10000,"max_segment_events":250000,"classes":["ordinary","human_read"]}
```

| Champ | Sens | Bornes |
|---|---|---|
| `min_age_seconds` | Seuls les événements dont l’heure de réception maximale précédente a au moins cet âge | 86 400 (24 heures) ou plus |
| `keep_recent_events` | Événements les plus proches de la tête, jamais inclus dans un segment | 1 à 1 000 000 |
| `max_segment_events` | Plus grand segment, en événements archivés | 1 à 1 000 000 |
| `classes` | `ordinary`, `human_read`, `workload_read` : tout sous-ensemble non vide, dans cet ordre | au moins une |

Le plancher de 24 heures existe parce qu’un identifiant d’événement récupéré n’est plus dans la base vivante : un producteur qui le réessaierait plus tard ne serait pas reconnu comme doublon. Après une rétention, la base refuse tout événement ordinaire déclaré à l’horizon archivé ou avant (`event_predates_archive`), et `verify` signale un identifiant réutilisé (`duplicate_event_id`).

## Base native V1 d’un tenant

Une base native est choisie par `--tenant-id` parmi les sources possédées de l’installation, désignées par les mêmes fichiers privés que pour le gateway. `--data` et ces options s’excluent.

```sh
OWNED=(--human-sources-manifest "$MANIFEST"
  --tenants-file "$TENANTS" --human-control-config-revision "$CONTROL_REVISION")
# Avec OIDC sélectionné, ajouter : --oidc-config "$OIDC" --human-oidc-mapping-revision "$MAPPING_REVISION"
```

Une commande prend tous les verrous du propriétaire de l’installation pendant toute sa durée, mais n’ouvre que la base du tenant choisi, qui enregistre une incarnation de démarrage comme un démarrage du gateway ; le prévol de l’union peut lire les autres bases de tenant mais ne les ouvre jamais en écriture, et elles ne sont pas écrites. Ces verrous sont exclusifs et pris sans attente : une commande lancée pendant qu’un gateway ou une autre commande les tient est refusée aussitôt avec `owned_sources_busy`, et un gateway démarré pendant une commande est refusé à son démarrage. Une longue copie ou archive ne bloque donc jamais un gateway vivant ; elle ne s’exécute que contrôle arrêté. Chaque commande sur une base native exige donc `--confirm-control-stopped` ; `plan`, `verify` et `export` n’ont aucun effet de rétention mais ne sont pas en lecture seule. Passer le `--max-events` du gateway ; le plafond de charge utile est celui de la configuration possédée, `--audit-max-bytes` est donc refusé avec ces options.

```sh
agentsandbox audit-retention plan --tenant-id "$TENANT" "${OWNED[@]}" --policy "$POLICY" \
  --checkpoint-dir "$CHECKPOINTS" --confirm-control-stopped
agentsandbox audit-retention apply --tenant-id "$TENANT" "${OWNED[@]}" --policy "$POLICY" \
  --through-seq "$LAST_SEQ" --expect-plan "$PLAN_SHA256" --checkpoint-dir "$CHECKPOINTS" \
  --archive-dir "$ARCHIVES/segment-1" --confirm-control-stopped
agentsandbox audit-retention verify --tenant-id "$TENANT" "${OWNED[@]}" \
  --archive-dir "$ARCHIVES/segment-1" --confirm-control-stopped
agentsandbox audit-retention export --tenant-id "$TENANT" "${OWNED[@]}" \
  --archive-dir "$EXPORTS/2026-11" --confirm-control-stopped
```

Un epoch possédé dure au plus 12 secondes (`MAX_EPOCH_TIME`) : une commande n’en tient un que pendant des phases vérifiées courtes. Un premier epoch de lecture lit et vérifie la tête par la transaction vérifiée de la source du tenant. Le parcours du plan, l’écriture et la relecture de l’archive, la vérification, les exports et les copies de sauvegarde s’exécutent ensuite hors de tout epoch, sous le verrou de la base et les verrous du propriétaire, et un second epoch de lecture vérifie que la tête n’a pas bougé (`live_head_moved` ; `backup_head_drift` pour une sauvegarde). Un `apply` relancé recherche son segment enregistré sous le premier epoch et relit l’archive hors de lui. Chaque ouverture enregistre une incarnation de démarrage après la tête vue par `plan` ; `apply` accepte donc le plan examiné lorsque seules des incarnations de démarrage d’ouvertures possédées suivent sa tête planifiée, que cette tête figure toujours dans la chaîne avec son hash, et que le plan reconstruit à cette tête a le hash examiné ; il enregistre et restitue ce hash. Une ouverture du gateway entre les deux enregistre le même type d’incarnation et est acceptée de même, pourvu qu’elle n’ait rien écrit d’autre. Au plus 1 024 tels enregistrements peuvent suivre la tête planifiée ; au-delà, ou après tout autre événement, `apply` refuse avec `plan_mismatch` : planifier à nouveau. `apply` ne prend l’epoch d’écriture du propriétaire que pour sa transaction de récupération, qui supprime les événements feuilles du segment avec comptage exact des octets et classes, enregistre le segment et valide de façon inductive le catalogue, la liaison tenant, le quota d’octets, le rejeu du registre des segments ainsi que le condensat retenu et la borne du nouveau segment avant de valider (en réutilisant le snapshot validé à l’ouverture au lieu de rebalayer toute la chaîne vivante restante) : sa durée croît avec le segment plutôt qu’avec la base vivante restante, et un segment plus court (`max_segment_events`) raccourcit donc la transaction de récupération. Si le commit ne peut pas être confirmé, par exemple après un epoch d’écriture expiré, la commande signale `retention_commit_unconfirmed` avec l’archive ; relancer la même commande restitue le reçu si le segment a été validé, ou refuse `archive_destination_not_new` sinon, et l’opérateur applique alors dans un nouveau répertoire. La durée d’ouverture continue de croître linéairement avec la taille de la base, puisque chaque ouverture vérifie tout le Store hors de tout epoch ; voir [Taille du Store, durée d’ouverture et epoch owned](../local/README.fr.md#taille-du-store-durée-douverture-et-epoch-owned) pour les mesures et la limite restante après une écriture externe. Les étapes de revue, de conservation et de vérification de la procédure ci-dessous sont les mêmes ; les bases natives V1 n’ont aucune étape `install`.

Les bases natives V1 portent la capacité de rétention dès leur création ; la sous-commande historique `audit-retention install` a été retirée avec le format Legacy 13 ([décision](../../engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)). Une base native créée avant l’existence de la capacité n’a pas de marqueur de rétention et n’en recevra jamais ; la recréer, les bases locales étant jetables. Sur une base native, le marqueur est validé comme un marqueur installé (espace de noms de contrôle et tête précédente) ; contrairement aux marqueurs du catalogue natif, sa position exacte dans le préfixe de création et le premier reçu ne sont pas liés.

## Procédure étape par étape (base native V1 d’un tenant)

Exécuter chaque commande avec le compte de contrôle, les mêmes `--max-events` et arguments de sources possédées (`"${OWNED[@]}"`) que le gateway. Arrêter d’abord le gateway, le dashboard et les brokers du tenant ; chaque sous-commande exige `--confirm-control-stopped`. C’est une attestation de l’opérateur, pas un fencing à l’exécution ; les commandes tiennent aussi le verrou du propriétaire et le verrou d’écriture SQLite pendant leur transaction vérifiée. Les bases natives V1 intègrent déjà la capacité de rétention dès leur création (aucun `install` ni chemin `--data` Legacy n’existe en V1).

1. **Facultatif, recommandé avec les points de contrôle signés.** Signer la tête courante (`ai-guard-audit-checkpoint create`) et laisser le détenteur de l’ancre avancer l’ancre indépendante.
2. **Planifier.** L’ouverture du Store du tenant inscrit un événement `control.review_authority.incarnation`. La planification préserve les événements à archiver et le registre des segments.

   ```sh
   agentsandbox audit-retention plan --tenant-id "$TENANT" "${OWNED[@]}" --policy "$POLICY" \
     --checkpoint-dir "$CHECKPOINTS" --confirm-control-stopped
   ```

   `plan` et `apply` exigent un choix explicite : passer chaque répertoire de points de contrôle du tenant (`--checkpoint-dir`, répété pour les répertoires de continuation), ou attester `--without-signed-checkpoints`. Sans l’un des deux, la commande refuse. Un événement récupéré à une position signée dont la séquence reste couverte par la tête vivante fait refuser cette position par `ai-guard-audit-checkpoint verify` avec `database_diverged` (`database_truncated` est renvoyé lorsque la tête vivante est plus courte que la position signée).

   Relire `plan.first_seq`, `plan.last_seq`, `plan.reclaimed_events`, `plan.reclaimed_by_class`, `usage_before` et `usage_after_reclaim`. Conserver `plan_sha256`.
3. **Appliquer** le plan relu dans un nouveau répertoire, sous un parent privé existant :

   ```sh
   agentsandbox audit-retention apply --tenant-id "$TENANT" "${OWNED[@]}" --policy "$POLICY" \
     --through-seq "$LAST_SEQ" --expect-plan "$PLAN_SHA256" --checkpoint-dir "$CHECKPOINTS" \
     --archive-dir "$ARCHIVES/segment-1" --confirm-control-stopped
   ```

   `apply` recalcule le plan dans sa transaction et refuse avec `plan_mismatch` si quoi que ce soit a changé ; sur une base native, des incarnations de démarrage écrites après la tête planifiée (au plus 1 024) sont le seul changement accepté (voir [Base native V1 d’un tenant](#base-native-v1-dun-tenant)). Il écrit et relit l’archive avant de retirer quoi que ce soit.
   Si la réponse se perd ou si `retention_commit_unconfirmed` apparaît, conserver l’archive et relancer la même commande. Une fois le plan enregistré et l’archive vérifiés, la commande restitue le reçu d’origine sans effectuer une nouvelle récupération. Si le reçu reste indéterminé, exécuter `verify` avec l’archive et examiner son résultat avant de planifier un nouvel `apply`.
4. **Préserver l’archive.** Copier le répertoire d’archive vers deux emplacements durables et noter son `manifest_sha256` par un autre canal. Supprimer une archive rend son préfixe invérifiable.
5. **Vérifier**, puis redémarrer le plan de contrôle :

   ```sh
   agentsandbox audit-retention verify --tenant-id "$TENANT" "${OWNED[@]}" \
     --archive-dir "$ARCHIVES/segment-1" --confirm-control-stopped
   ```

6. **Facultatif.** Signer la nouvelle tête, qui inclut désormais l’enregistrement de rétention.

Relancer `plan` et `apply` pour chaque segment suivant ; chaque nouvelle archive se chaîne à la précédente.

## Vérifier de bout en bout

`verify` inscrit un événement `control.review_authority.incarnation` à l’ouverture du Store du tenant. La vérification préserve les archives et les événements existants et porte sur les éléments suivants.

- la chaîne vivante, y compris le préfixe clairsemé : chaque événement conservé se hache sur lui-même, chaque segment conserve exactement ses événements comptés et sa borne ;
- que chaque segment a son archive, dont le registre vivant enregistre l’empreinte du manifeste ;
- que chaque archive est une chaîne valide depuis la fin de la précédente, en partant du hash nul ;
- que chaque événement conservé est identique octet pour octet à sa copie archivée et que chaque événement absent est un événement que le segment avait le droit de récupérer (`unaccounted_loss` sinon) ;
- le décompte de la récupération et les instantanés des vues persistés, recalculés depuis les archives ;
- qu’aucun événement vivant ne réutilise l’identifiant d’un événement récupéré.

Une archive transmise à `verify` mais absente du registre est signalée par l’avertissement `orphan_archive` : c’est ce que laisse un `apply` interrompu, et rien de ce qu’elle contient n’a été récupéré.

Pendant que le gateway tourne, `agentsandbox verify-audit --archive-dir A1 --archive-dir A2 …` demande d’abord au gateway son contrôle d’intégrité, qui couvre la chaîne vivante, son préfixe clairsemé et l’engagement de chaque segment sur les lignes conservées (`retained_sha256`). Il vérifie ensuite chaque archive contre le registre de rétention que le gateway rapporte : chaîne depuis le hash nul, empreintes des manifestes, décompte de la récupération et instantanés des vues. Sur une base qui a des segments, `verify-audit` échoue si une archive manque.

## Export vérifiable

`export` écrit le même format d’archive pour une plage vivante contiguë, sans rien récupérer, dans un nouveau répertoire. `verify --archive-dir` la contrôle ensuite contre la base vivante. L’utiliser pour remettre à un auditeur une copie vérifiable de l’historique récent.

```sh
agentsandbox audit-retention export --tenant-id "$TENANT" "${OWNED[@]}" --archive-dir "$EXPORTS/2026-11" --confirm-control-stopped
```

## Sauvegarde vérifiée d’une base native

`agentsandbox audit-backup` copie une base native V1 d’un tenant (format 15 ou format 16) dans un **nouveau** répertoire privé et prouve la copie. La remise en service d’une sauvegarde sort du périmètre V1, par la [décision du mainteneur du 29 novembre 2026](../../engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright) : la V1 livre la sauvegarde vérifiée seulement, le logiciel n’est pas distribué, et les bases locales de développement et de recette sont jetables et peuvent être recréées. Recopier `tenant.sqlite` en place n’est pas une restauration : le manifeste possédé lie chaque base de tenant à l’identité physique de son fichier, le démarrage possédé refuse donc une copie sur un autre inode, même au chemin d’origine.

```sh
agentsandbox audit-backup create --tenant-id "$TENANT" "${OWNED[@]}" \
  --backup-dir "$BACKUPS/2026-11-29" --confirm-control-stopped
agentsandbox audit-backup verify --tenant-id "$TENANT" --backup-dir "$BACKUPS/2026-11-29"
```

`create` ouvre les sources possédées comme les autres commandes natives (incarnation de démarrage, `--confirm-control-stopped`), lit la tête vivante sous un premier epoch de lecture court, copie la base avec l’API de sauvegarde SQLite dans `tenant.sqlite`, puis prouve la copie : catalogue exact, liaison au tenant, chaîne vérifiée depuis sa genèse y compris un préfixe conservé clairsemé, projections de contrôle, registre de rétention et `PRAGMA integrity_check`. Elle relit la tête vivante sous un second epoch de lecture court, et seulement ensuite écrit `backup-manifest.json` (`ai-guard.audit.backup.v1`) : identifiants du tenant, de l’installation et de la source, format, séquence et hash de tête, événements stockés, préfixe archivé et nombre de segments, taille et SHA-256 de la copie. Un répertoire sans manifeste n’est pas une sauvegarde ; un `create` refusé le nomme `incomplete_backup`. `create` et `verify` acceptent les deux formats natifs 15 et 16 (`backup_requires_native_format` refuse les formats plus anciens ou non natifs) ; les opérations de rétention (`audit-retention`) conservent leur propre portée de formats séparément.

`verify` n’ouvre aucune source vivante et n’exige aucun arrêt. Elle désactive les objets de schéma de confiance, vérifie le manifeste, la taille et le SHA-256 de la copie, puis la copie elle-même (en-tête et catalogue exact avant toute autre requête) face aux têtes du manifeste et à l’installation et la source nommées par l’ancre durable de la copie, et que la copie reste inchangée après ces contrôles en lecture seule. Elle prouve qu’une sauvegarde est cohérente avec son manifeste, pas qu’elle est authentique : le manifeste n’est pas signé, et qui peut réécrire les deux fichiers peut produire une paire cohérente. Consigner le SHA-256 du manifeste hors bande et conserver au moins deux copies de chaque répertoire de sauvegarde, comme pour les archives de rétention.

## Résultats et erreurs

Chaque commande affiche un document JSON. Le code de sortie `0` est un succès, `2` un refus avec un code fermé (la purge, l’archive ou la sauvegarde demandée n’est pas appliquée ; noter que toute commande qui ouvre les sources possédées enregistre néanmoins une incarnation de démarrage dans la tête du Store du tenant — voir [Limites](#limites)), `1` une erreur opérationnelle.

| Code | Sens | Que faire |
|---|---|---|
| `retention_capability_missing` | Une base n’a pas de marqueur de capacité de rétention (chemin historique format 13 ; `audit-retention install` a été retiré en V1) | Utiliser ou recréer une base native V1, qui porte la capacité dès sa création |
| `control_stop_attestation_required` | Une commande sur sources possédées sans `--confirm-control-stopped` | Arrêter le gateway, le dashboard et les brokers, puis la passer |
| `owned_tenant_source_missing` | Les sources possédées n’ont aucune base de tenant pour `--tenant-id` | Vérifier le tenant et le manifeste |
| `retention_requires_format` | L’opération de rétention demandée refuse le format de la base | Vérifier le format physique avant d’appliquer un plan. La purge d’une base native V1 exige le format 15. |
| `policy_invalid` | La politique est mal formée, conserve moins de 24 heures ou liste les classes dans le désordre | Corriger la politique |
| `nothing_to_reclaim` | Aucun événement de la plage admise n’est encore récupérable | Attendre, ou revoir la politique |
| `range_invalid` | `--through-seq` est hors de la plage admise | Planifier à nouveau |
| `plan_mismatch` | La base a changé depuis la relecture du plan : un événement autre qu’une incarnation de démarrage, ou plus de 1 024 d’entre elles, suit la tête planifiée | Planifier à nouveau |
| `archive_destination_not_new` | Le chemin d’archive existe | Choisir un nouveau chemin |
| `archive_destination_unavailable` | Le parent manque ou n’est pas un répertoire privé | Créer un parent privé (`0700`) |
| `archive_destination_reserved` | L’archive partage le parent physique de SQLite et son nom est réservé par SQLite ou contient des caractères hors ASCII | Choisir un nom ASCII en dehors de l’espace de noms SQLite ou un autre parent privé |
| `archive_write_failed`, `archive_unverified` | L’archive n’a pas pu être écrite ou vérifiée | Conserver le répertoire pour le diagnostic et exécuter `verify` avant un nouvel `apply` |
| `retention_commit_unconfirmed` | L’archive est complète et le commit de la base reste indéterminé, par exemple après un epoch d’écriture expiré | Conserver l’archive et relancer la même commande : elle restitue le reçu si le segment a été validé, ou refuse `archive_destination_not_new` sinon ; exécuter alors `verify` et appliquer dans un nouveau répertoire |
| `owned_sources_busy` | Un gateway en marche ou une autre commande de maintenance tient les sources possédées | Rien n’a été ouvert ; l’arrêter, puis recommencer |
| `live_head_moved` | La tête vivante a changé entre deux epochs d’une même commande | Rien n’a été récupéré ; une archive ou un export déjà écrit est nommé (`orphan_archive`, `unconfirmed_export`) et ne doit pas servir ; arrêter le contrôle et recommencer dans un nouveau répertoire |
| `backup_source_mismatch` | `verify` : l’ancre durable de la copie nomme une autre installation ou une autre source que son manifeste. `create` : l’ancre de la base vivante diffère de sa source possédée, et rien n’est publié | `verify` : utiliser une autre copie de la sauvegarde. `create` : conserver le répertoire incomplet et le signaler comme un défaut |
| `reclaim_referenced_event` | Une projection référence un événement choisi pour la récupération | Rien n’a été récupéré ; le signaler comme défaut |
| `checkpoint_log_unavailable` | Un `--checkpoint-dir` est illisible ou appartient à un autre tenant | Rien n’a changé ; corriger le chemin |
| `snapshot_too_large` | L’instantané des vues historiques dépasse 8 Mio | Rien n’a été récupéré |
| `event_predates_archive` | Un ajout ordinaire déclaré à l’horizon archivé ou avant | Le producteur doit envoyer un nouvel événement |
| `backup_destination_not_new`, `backup_destination_unavailable`, `backup_destination_reserved` | Le répertoire de sauvegarde existe, son parent n’est pas un répertoire privé, ou il est dans l’espace de noms SQLite | Choisir un nouveau chemin sous un parent privé (`0700`) |
| `backup_requires_native_format` | La base n’est pas une base native au format 15 ou au format 16 | Utiliser une base native V1 au format 15 ou au format 16 |
| `backup_head_drift`, `backup_write_failed`, `backup_invalid` (`create`) | La tête vivante a bougé, la copie n’a pas pu être écrite, ou elle ne se vérifie pas | Rien n’a changé dans la base vivante ; conserver le répertoire incomplet pour diagnostic, arrêter le contrôle et recommencer dans un nouveau répertoire |
| `backup_manifest_invalid`, `backup_digest_mismatch`, `backup_manifest_mismatch`, `backup_invalid`, `backup_tenant_mismatch`, `backup_unavailable` (`verify`) | La sauvegarde est incomplète, altérée, d’un autre tenant ou illisible | Utiliser une autre copie de la sauvegarde |
| `archive_missing`, `archive_manifest_mismatch`, `archive_chain_invalid`, `archive_digest_mismatch`, `retained_event_diverges`, `unaccounted_loss`, `duplicate_event_id`, `snapshot_mismatch`, `export_diverges` | Refus de `verify` | Restaurer l’archive depuis une copie ; enquêter avant toute nouvelle rétention |

## Limites

- La chaîne vivante n’est pas signée. Face à qui peut réécrire à la fois la base vivante et ses archives, seuls les [points de contrôle signés](../audit-signatures/README.fr.md) avec une ancre indépendante détectent une réécriture cohérente.
- Les audits de lecture humaine et les reçus de lecture workload récupérés sont vérifiés comme octets chaînés ; ils ne sont pas revalidés contre la projection d’identité ou de relais à leur position.
- Après qu’un segment liste `workload_read`, un binaire antérieur ne peut plus lire le registre : aucun retour arrière. Cette classe est sans effet sur Store16, où `reclaim_segment` refuse le format 16.
- La capacité en événements compte les événements stockés ; la longueur de la chaîne continue de croître. Les budgets d’audit des lectures humaines et des workloads repartent à chaque borne de segment.
- Cette version ne récupère jamais d’événement structurel ; voir plus haut.
- Sur un Store16 natif, `plan` vérifie l’origine de la base et consulte le catalogue hérité au format 15. La phase `reclaim_segment` de `apply` contrôle le format physique et refuse le format 16. La purge effective de Store16 reste hors qualification. Auth5, l’egress G05 et la qualification opérateur complète de Store16 restent des lots distincts. MySQL et le volume Compose sortent du périmètre de maintenance actuel. Le format 14 quitte le produit. La V1 livre uniquement la sauvegarde vérifiée.
- La sélection en lecture seule d’un worker clos pour le scellement **n’est pas servie sur une base native** (`NOT_RUN`) : elle n’a aucun appelant natif, et son refus d’un export en attente attend l’admission native des workers supervisés (éléments d’ingénierie F/R1).
- `reclaim_referenced_event` reste un refus défensif commun aux deux chemins. Aucun état natif ne l’atteint, car chaque projection référence des événements structurels jamais récupérés ; aucun test ne l’exerce.
- Chaque commande, y compris en lecture (`plan`, `verify`, `export`, `audit-backup create`), enregistre un événement d’incarnation dans la base du tenant choisi, au-delà de son budget ordinaire. Un autre tenant à son plafond physique absolu ne bloque plus cette maintenance. Un tenant dont la propre base a atteint son plafond physique absolu ne peut pas être ouvert, même seul, car l’ouverture exige cette incarnation ; un mode d’ouverture qui n’en enregistre aucune est un suivi (`NOT_RUN`).
- Lorsque `apply` accepte un plan examiné à une tête antérieure, son enregistrement de rétention conserve le hash du plan examiné mais pas cette tête : le hash ne peut être recalculé qu’à partir de la sortie `plan` de l’opérateur, à conserver avec l’archive.
- Les sources possédées natives V1 n’acceptent plus `--human-credentials-envelope` (retiré avec les credentials techniques partagés) ; passer directement `--human-sources-manifest`, `--tenants-file` et `--human-control-config-revision`.
- Un refus d’ouverture des sources possédées est une erreur opérationnelle (code de sortie `1`) dont le message ne nomme aucune valeur privée ; conserver les sources, le manifeste et les credentials, et vérifier les mêmes éléments que pour un refus de démarrage du gateway.
