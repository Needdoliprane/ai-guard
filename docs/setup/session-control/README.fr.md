# Préparer une session et envoyer une consigne

[English](README.md)

## Dashboard avec sources owned

Utilisez un dashboard et un gateway configurés en `owned_sources`. Connectez-vous avec un compte nominatif et sélectionnez un contexte personnel. Demandez à l’opérateur l’identifiant opaque de la cible de lancement et sa révision courante. Le contexte doit autoriser chaque action séparément. [Sources owned](../identity/OWNED_SOURCES.fr.md)

1. Ouvrez **Nouvelle session IA**, saisissez la cible et la révision publiées, puis choisissez **Préparer le lancement**. Vérifiez la préparation retenue, son expiration et son reçu d’audit. La préparation laisse le worker et le quota intacts.
2. Choisissez **Lancer la session** pour valider cette préparation. Le reçu d’acceptation identifie la session et son grant nominatif. Consultez les observations du broker et du runtime pour établir l’admission et le démarrage.
3. Si le résultat est inconnu, utilisez **Réessayer le même lancement** depuis le même contexte. Cette action reprend l’opération et la préparation déjà soumises. Le contrôle peut restituer un reçu existant après expiration de la préparation. Un refus pendant la réconciliation laisse l’issue initiale inconnue.
4. **Envoyer une consigne** exige une liaison de conversation courante pour la session, le worker, la tentative et l’époque d’entrée exacts. Vérifiez la destination avant l’envoi. Relisez le reçu pour distinguer enregistrement, transmission, acquittement et livraison inconnue. L’acquittement porte sur le protocole du fournisseur. Observez séparément les actions qui en découlent.

Pour retrouver une session existante, ouvrez **Ressources** et choisissez **Consulter le canal** sur une session dont vous êtes propriétaire. Le dashboard relit la liaison auprès du gateway. Choisissez **Utiliser ce canal** quand il est actif et que son échéance permet encore l’envoi. **Relire le canal** vérifie son état courant. Si l’époque d’entrée change, sélectionnez explicitement le nouveau canal.

Si votre contexte autorise l’envoi et ne propose pas la vue Ressources, ouvrez **Sessions** et saisissez l’identifiant exact d’une session dont vous êtes propriétaire. Le gateway vérifie le contexte, le tenant et la propriété de la session.

Avec une session OIDC admise, une préparation appartient à cette session : le gateway inscrit avec elle son identifiant d’authentification et sa génération. Seule cette session peut la relire, la rejouer ou la lancer ; après une déconnexion, une nouvelle session de la même personne est refusée (`permission_denied`) et prépare de nouveau. L’expiration retenue est la plus proche de celle demandée, de l’expiration du contexte personnel et de l’échéance propre de la session ; le reçu indique la valeur retenue. Le grant de la session lancée peut survivre à la session humaine, mais aucun effet broker n’a lieu sans la session OIDC courante. Le broker refuse les initiateurs OIDC tant que le contrôle ne peut pas vérifier cette session.

L’implémentation actuelle couvre les opérations durables du plan de contrôle et les vues du dashboard. Les tests du composeur du broker utilisent un enfant stdio contrôlé et un vrai Store owned. Le raccord à l’admission supervisée de production et les parcours complets avec runtimes et fournisseurs restent ouverts. [Contrat de session](../../engineering/SESSION_CONTROL.fr.md) · [Gates de qualification](../../engineering/PRODUCTION_READINESS.md)

## Provisionner une cible de session native

Une installation owned native (SQLite 15 créée neuve) ne lance que des cibles de version 2. Une cible de version 2 porte son contenu d'exécution : le broker owned désigné (`broker_id`), le nom du profil privé de ce broker, l'identité opaque de la source autorisée et un gabarit de lancement fermé. Le gabarit fixe la commande, le profil, la référence et l'empreinte de l'image, les limites, le réseau, le preset de sécurité, le fournisseur et la capture de sortie. Le broker ne remplit que la session attribuée par le lancement, l'autorité runtime de son binding moteur et l'empreinte de la copie filtrée réelle. La première tranche native admet le fournisseur generic avec le réseau `none`, un preset batch sans logs moteur, sans credential, sans résolution de fournisseur ni egress ; toute autre combinaison est refusée.

1. Arrêter le gateway, le dashboard, l'ingress et les brokers. La commande prend les verrous propriétaires ; un gateway actif la fait refuser.
2. Écrire un fichier privé (mode `0600`) contenant une commande `ProvisionSessionLaunchTargetV1` : un nouvel `operation_id`, la révision précédente attendue (`0` pour une nouvelle cible) et l'enregistrement de la cible en `version: 2`, avec ses `launchers` humains triés et sa section `execution`. Le fichier ne nomme aucun chemin hôte ni credential. Prendre `source_identity_hash` dans la sortie de `agentsandbox broker source-identity` sur le broker désigné ([profil d'exécution owned](../broker/README.fr.md#configurer-un-profil-dexécution-owned)). Le gabarit doit décrire le lancement que ce broker prépare : `cwd` de commande `/workspace`, image et profil de politique du profil, `cpu_millis` 2000, `memory_bytes` 1073741824, `pids_limit` 256, `fixed_sandbox_v2`, restart `no` et politique d'import 1. Cible : la réservation supervisée comparera le lancement préparé au gabarit et refusera toute différence ; ce membre n'est pas encore raccordé. Le provisionnement exige la concession courante du broker désigné (ni révoquée ni expirée), déclarant une autorité du runtime du gabarit (`docker` ou `podman`) ; sinon il est refusé avec `PermissionDenied` et rien n'est publié. Un profil broker owned n'exécute que Docker tant qu'aucun profil de démarrage Podman natif n'existe : un gabarit Podman n'a donc pas encore de broker pour l'exécuter.
3. La publier avec les options explicites des sources owned du gateway :

   ```sh
   agentsandbox human-sources provision-session-target \
     --human-sources-manifest /absolute/private/manifest.json \
     --human-credentials-envelope /absolute/private/technical-credentials.json \
     --tenants-file /absolute/private/tenants.json \
     --human-control-config-revision <revision> \
     --target-file /absolute/private/target.json \
     --confirm-control-stopped
   ```

   La sortie standard est le reçu engagé, avec sa séquence et son empreinte d'audit. Relancer le même fichier rend le même reçu (`replayed: true`) ; un contenu différent sous le même `operation_id` est refusé comme conflit. Provisionner une nouvelle révision ferme tout lancement fait sur la précédente avant que son broker ne le réserve.
4. Redémarrer le gateway. Seul le broker désigné par la révision qu'un lancement a engagée peut lire ce lancement, par les routes d'exécution owned : son matériel (`GET`) et la boîte de lancements de son broker (`POST` avec `Content-Type: application/json`, sinon `400 owned_execution_invalid_request`). Un autre broker, y compris celui qu'une révision ultérieure désigne, un autre tenant ou une entrée de catalogue de version 1 reçoit `404 owned_execution_not_found`, comme pour un lancement absent. Le broker désigné reçoit `409 owned_execution_launch_closed`, et la boîte ne liste plus le lancement, lorsque la cible a été reprovisionnée ou désactivée, que la session a été arrêtée, que l'échéance est passée ou que l'initiateur a perdu le droit (compte inactif, appartenance modifiée ou inactive, `launch_session` retirée, absent des `launchers` de la cible). Il reçoit `403 owned_execution_forbidden` lorsque sa concession courante ne déclare plus d'autorité du runtime du gabarit.

**État actuel :** la commande de provisionnement, la validation de la cible, les lectures broker du matériel et de la boîte de lancements, et l'entrée broker `execute-launch` jusqu'à sa réservation de journal existent avec des tests hors ligne. Tant que le membre de décision owned n'est pas raccordé, le broker complète chaque réservation de lancement par un rejet durable `decision_unavailable`, avant la porte de démarrage, la source et toute préparation. La décision owned, la réservation supervisée et le reste de la chaîne arrivent dans les tranches suivantes ; le contrôle d'identité de la source et la préparation après la porte de démarrage sont donc `NOT_RUN`, comme le runtime Linux et l'exécution runtime (les tests hors ligne s'exécutent sous Linux). Un lancement rejeté avec `decision_unavailable` le reste : une fois le membre de décision raccordé, son initiateur fait un nouveau lancement.

## Arrêter une session native

L'initiateur d'une session native, ou un détenteur de `stop_session` disposant d'un partage `metadata` sur le grant de session, l'arrête par `POST /api/v1/human/owned/sessions/{session_id}/stop` avec `{"version":1,"operation_id":"<uuid>"}` dans son contexte personnel ([API](../../api.md#arrêt-humain-dune-session-native--human-stop-of-a-native-session)). Une session a un seul STOP ; le redemander rend le même reçu. Un appelant qui ne peut pas l'arrêter reçoit `404 not_found`, comme pour une session absente. Un administrateur du tenant qui détient `stop_session` peut l'accorder à un membre ([guide identité](../identity/README.fr.md#activer-les-capacités-des-droits-humains)) ; le propriétaire de la session la partage avec `metadata`.

Seul le contexte personnel d'un humain local peut arrêter une session : un contexte d'administration est refusé `403 permission_denied`, et une preuve OIDC reçoit `503 identity_unavailable` sur le gateway owned, qui ne sert pas encore OIDC pour cette route. Dans les deux cas, rien n'est demandé. Si le gateway répond `503 audit_unavailable`, rien n'a été demandé. Utiliser le STOP local d'urgence du broker sur l'hôte du broker ([contrôle de session](../../engineering/SESSION_CONTROL.fr.md#arrêter-une-session-native)).

**État actuel :** le STOP du gateway, la lecture `StopInbox` du broker, son relevé et le STOP local d'urgence existent avec des tests hors ligne ; l'arrêt d'un worker en cours sur un vrai runtime est `NOT_RUN`.

## Préparer et confirmer sur SQLite Legacy

Le CLI Legacy utilise un compte local nominatif et un contexte personnel doté de `launch_session`. L’opérateur provisionne une cible fixe pour ce compte et son organisation. Cette procédure couvre la préparation et la confirmation. L’admission par le broker et le démarrage par le runtime restent ouverts pour ce profil.

### Maintenance opérateur

1. Utilisez la base SQLite existante du tenant, de format 10 à 13. Arrêtez le gateway, les brokers et les redémarrages automatiques avant d’indiquer `--confirm-control-stopped`. Si nécessaire, installez d’abord le marqueur `human_rights_v2` avec `migrate-human-rights` et une nouvelle sauvegarde distincte. [Migration des droits humains](../identity/README.fr.md#activer-les-capacités-des-droits-humains)
2. Renseignez `tenant_db` et `tenant_id` avec le chemin de la base et le tenant. Choisissez un chemin `prepare_backup` libre dans un répertoire privé, puis installez la capacité de préparation distincte.

   ```sh
   agentsandbox enable-legacy-session-prepare \
     --data "$tenant_db" --tenant-id "$tenant_id" \
     --backup "$prepare_backup" --confirm-control-stopped
   ```

   Utilisez les mêmes paramètres de capacité d’audit pour les deux commandes de maintenance. Les valeurs par défaut suivent celles du gateway à 100 000 événements et 256 Mio. Passez `--max-events` ou `--audit-max-bytes` si le gateway configure une autre limite et indiquez la seconde en octets. Si le gateway utilise un fichier privé `--audit-capacity-file`, passez ce fichier. Avec un registre de tenants, enregistrez uniquement l’objet `audit_capacity_policy` de ce tenant dans un fichier JSON privé et passez ce fichier. Une incompatibilité entre plafond et politique est refusée avant l’ouverture de SQLite. Lorsque la politique est valide et le budget ordinaire plein, l’écriture est refusée pour préserver les réserves STOP et identité.

   Conservez la sauvegarde vérifiée et le rapport JSON. `from_version` et `to_version` indiquent tous deux le format de la base existante. `backup_path`, `genesis_seq` et `genesis_hash` identifient la sauvegarde et le marqueur. Une seconde installation est refusée. En cas de perte du rapport, conservez la sauvegarde et recherchez `control.legacy_session_prepare.genesis` dans l’audit du tenant avant toute nouvelle tentative. La migration actuelle vers `owned_sources` refuse une base qui porte ce marqueur. [Maintenance des sources humaines](../human-sources-maintenance/README.fr.md)

3. Avec le contrôle toujours arrêté, provisionnez la cible depuis un fichier JSON privé désigné par `target_file`. Pour une nouvelle cible, utilisez `expected_revision: 0` et la révision de catalogue `1`. La cible fixe les comptes locaux autorisés, l’incarnation du broker et la révision de son grant, ainsi qu’une spécification de lancement `generic` avec `fixed_sandbox_v2` et `network: none`, sans credential fournisseur. [Format de la cible](../../../src/control/session_control.rs) · [Grants broker](../workloads/README.fr.md#préparer-un-grant-ou-une-révocation-de-broker-par-cli)

   ```sh
   agentsandbox human provision-legacy-session-target \
     --data "$tenant_db" --tenant-id "$tenant_id" \
     --target-file "$target_file" --confirm-control-stopped
   ```

   Pour lier une révision de cible au projet local du broker, ajoutez `--broker-registry "$broker_registry"`. Utilisez l’hôte du broker et le montage prévu pour le projet. Conservez le registre JSON V2 dans un répertoire privé et le fichier en mode `0600`. Dans le profil désigné par le `broker_profile_id` de la cible, ajoutez une entrée `legacy_named_sources` avec le `launch_target_id` exact, la nouvelle révision du catalogue dans `target_revision` et le chemin absolu `source` sous l’une des racines `source_roots` du profil. Le tenant et le namespace de contrôle du profil doivent correspondre à ceux de la base.

   L’option calcule l’identité de la source et publie une cible V2 à partir d’un fichier V1. Pour un fichier V2, elle vérifie le `source_identity_hash` fourni contre le même mappage local. Rejouez avec le même fichier et la même option. Sans l’option, un fichier historique V1 conserve son format et un opérateur autorisé peut provisionner ou rejouer un fichier V2 existant avec son empreinte retenue. Publiez une nouvelle révision pour changer de source ou ajouter son identité à une cible V1 existante. Si le système de fichiers ne fournit pas la date de création du répertoire source, la commande refuse la publication. Conservez `workspace_manifest_digest` dans la spécification de lancement pour identifier le contenu filtré.

   Mettez à jour les lecteurs avant la première publication d’une cible V2. Un lecteur antérieur refuse cet historique même lorsque la version du schéma SQLite concorde. Les lecteurs autorisés de l’audit du tenant peuvent voir l’empreinte opaque. Conservez les chemins hôte dans le registre privé du broker.

   Le reçu JSON contient `target_id`, `target_revision`, `audit_seq` et `audit_hash`. Réutiliser le même fichier de cible et la même révision restitue le reçu d’audit d’origine avec `replayed: true`. Transmettez l’identifiant et la révision de la cible à l’utilisateur nominatif. Remettez le gateway Legacy en service pour les demandes humaines ci-dessous.

   La publication d’une cible active, la préparation d’un lancement et sa première confirmation nécessitent un credential workload valide pour le broker et l’incarnation désignés par le grant. Après une révocation, rétablissez un binding de broker valide. Publiez une nouvelle révision de cible si la révision du grant change.

### Demande nominative et rejeu

Indiquez l’origine du gateway Legacy dans `gateway` et votre fichier privé de credential local dans `credential_file`. Conservez le credential et les demandes dans des fichiers réguliers de mode `0600` appartenant au compte qui exécute le CLI, dans un répertoire privé. HTTP est disponible sur loopback. Pour HTTPS avec une AC privée, passez `--gateway-ca-file` avec la chaîne publique d’AC approuvée à chaque commande.

```sh
agentsandbox human identity --gateway "$gateway" --credential-file "$credential_file"
```

Reprenez l’identifiant du contexte personnel dans `context`. Enregistrez `prepare_request` dans un fichier JSON privé avec `version` à `1`, un nouvel UUID `operation_id`, les valeurs `launch_target_id` et `expected_target_revision` fournies par l’opérateur, et une échéance RFC 3339 `expires_at` dans la durée de validité du contexte et du credential.

```sh
agentsandbox human prepare-legacy-session --gateway "$gateway" \
  --credential-file "$credential_file" --context "$context" --request-file "$prepare_request"
```

Vérifiez la cible, la révision, l’échéance et le reçu d’audit. La préparation laisse le worker et le quota intacts et ne crée aucun grant de session. Enregistrez `confirmation_request` dans un fichier JSON privé avec `version: 1`, un nouvel `operation_id` et les mêmes `launch_target_id` et `expected_target_revision`. Recopiez l’`operation_id` de la demande de préparation dans `preparation_operation_id` et l’`input_hash` du reçu dans `preparation_input_hash`.

```sh
agentsandbox human confirm-legacy-session --gateway "$gateway" \
  --credential-file "$credential_file" --context "$context" --request-file "$confirmation_request"
```

Le reçu de confirmation contient `binding_ref`, `session_id`, `audit_seq` et `audit_hash`. Il atteste uniquement d’une confirmation retenue. L’admission par le broker, le grant, la réservation du worker et le claim de démarrage restent à établir.

Les nouvelles confirmations utilisent la version 2 de l’enregistrement d’audit. Le contrôle conserve la révision d’autorisation et la plus proche des échéances de la préparation, du contexte personnel et du credential local. Le rejeu du reçu conserve ces bornes. Une confirmation de version 1 reste rejouable avec une échéance d’admission inconnue.

Mettez à jour les lecteurs avant la première confirmation de version 2. Un lecteur antérieur déclare la source non saine après cette écriture, même à version de schéma SQLite identique. Utilisez la sauvegarde compatible et réconciliez l’autorité retenue avant un retour de version. [Guide d’exploitation](../../operations.md)

En cas de réponse perdue, conservez le fichier de demande et rejouez la même commande avec l’identifiant d’opération et le contenu d’origine. Un rejeu réussi indique `replayed: true` et restitue le reçu d’audit d’origine. Le gateway revérifie l’identité locale, l’appartenance et les droits courants sur la cible. Utilisez `human identity` pour obtenir un contexte personnel frais si nécessaire. Rejouer Prepare exige une échéance de demande encore valide. Le gateway peut restituer une confirmation déjà validée après l’expiration de la préparation. Une demande divergente ou un refus d’autorisation laissent l’issue initiale indéterminée.

Pour `migration_required`, vérifiez l’installation du marqueur de préparation. Pour `context_revoked` ou `permission_denied`, vérifiez l’appartenance, le contexte personnel et l’accès courant à la cible avant de réessayer. Pour `conflict`, relisez la révision de la cible et la demande retenue avant de choisir une autre opération.

Sur `e90e9b17`, `legacy_session_prepare_capability_is_explicit_and_survives_reopen` et `legacy_local_confirmation_survives_reopen_without_admission` passent sur SQLite et le routeur de recette. Ils couvrent les options de capacité explicites, les refus sans écriture et le rejeu des reçus. La reprise avec un gateway déployé et un vrai broker reste `NOT_RUN`. [Tests](../../../tests/human_rights_migration.rs) · [Contrat de session](../../engineering/SESSION_CONTROL.fr.md) · [Gates de qualification](../../engineering/PRODUCTION_READINESS.md)
