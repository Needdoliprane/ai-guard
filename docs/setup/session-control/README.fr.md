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

   Une cible SQLite Store 15 ou 16 peut conserver sa référence opaque. Cette version relit les anciennes cibles sans nom et préserve leurs empreintes enregistrées. Pour afficher un nom court public aux utilisateurs autorisés, renseigner `target.display_name`. Dès la publication d’une révision nommée, le binaire précédent rejette ce champ lors du rejeu de l’historique du tenant.

   Avant la première publication nommée, arrêter aussi les redémarrages automatiques. Sauvegarder chaque base native de tenant dans un nouveau répertoire privé avec `agentsandbox audit-backup create`, puis la contrôler avec `agentsandbox audit-backup verify`. Préserver l’installation d’origine. La V1 prend en charge la sauvegarde hors ligne vérifiée. La remise en service de la copie sort du périmètre V1, car le manifeste lie chaque base à l’identité physique de son fichier. Le gateway owned refuse une copie placée au chemin d’origine. [Procédure de sauvegarde V1 et fichiers à conserver](../human-sources-maintenance/README.fr.md#v1-backup-restore)

2. Écrire un fichier privé (mode `0600`) contenant une commande `ProvisionSessionLaunchTargetV1` : un nouvel `operation_id`, la révision précédente attendue (`0` pour une nouvelle cible) et l'enregistrement de la cible en `version: 2`, avec ses `launchers` humains triés et sa section `execution`. Le fichier ne nomme aucun chemin hôte ni credential. Prendre `source_identity_hash` dans la sortie de `agentsandbox broker source-identity` sur le broker désigné ([profil d'exécution owned](../broker/README.fr.md#configurer-un-profil-dexécution-owned)). Le gabarit doit décrire le lancement que ce broker prépare : `cwd` de commande `/workspace`, image et profil de politique du profil, `cpu_millis` 2000, `memory_bytes` 1073741824, `pids_limit` 256, `fixed_sandbox_v2`, restart `no` et politique d'import 1. Cible : la réservation supervisée comparera le lancement préparé au gabarit et refusera toute différence ; ce membre n'est pas encore raccordé. Le provisionnement exige la concession courante du broker désigné (ni révoquée ni expirée), déclarant une autorité du runtime du gabarit (`docker` ou `podman`) ; sinon il est refusé avec `PermissionDenied` et rien n'est publié. Un profil broker owned utilise `prearmed_start_profile` en mode `docker_minimal` pour Docker ou `podman_minimal` pour Podman.
3. La publier avec les options explicites des sources owned du gateway :

   ```sh
   agentsandbox human-sources provision-session-target \
     --human-sources-manifest /absolute/private/manifest.json \
     --tenants-file /absolute/private/tenants.json \
     --human-control-config-revision <revision> \
     --target-file /absolute/private/target.json \
     --confirm-control-stopped
   ```

   La sortie standard est le reçu engagé, avec sa séquence et son empreinte d'audit. Relancer le même fichier rend le même reçu (`replayed: true`) ; un contenu différent sous le même `operation_id` est refusé comme conflit. Provisionner une nouvelle révision ferme tout lancement fait sur la précédente avant que son broker ne le réserve.
4. Redémarrer le gateway. Seul le broker désigné par la révision qu'un lancement a engagée peut lire ce lancement, par les routes d'exécution owned : son matériel (`GET`) et la boîte de lancements de son broker (`POST` avec `Content-Type: application/json`, sinon `400 owned_execution_invalid_request`). Un autre broker, y compris celui qu'une révision ultérieure désigne, un autre tenant ou une entrée de catalogue de version 1 reçoit `404 owned_execution_not_found`, comme pour un lancement absent. Le broker désigné reçoit `409 owned_execution_launch_closed`, et la boîte ne liste plus le lancement, lorsque la cible a été reprovisionnée ou désactivée, que la session a été arrêtée, que l'échéance est passée ou que l'initiateur a perdu le droit (compte inactif, appartenance modifiée ou inactive, `launch_session` retirée, absent des `launchers` de la cible). Il reçoit `403 owned_execution_forbidden` lorsque sa concession courante ne déclare plus d'autorité du runtime du gabarit.

**État actuel :** la commande de provisionnement, la validation de la cible, les lectures broker du matériel et de la boîte de lancements, la décision owned, la réservation supervisée et l'exécution Docker native avec copie filtrée et export audité existent avec des tests automatisés (`tests/v1_native_e2e.rs`, tests logiciels et recette moteur réel). Un lancement rejeté avant démarrage reste rejeté : son initiateur soumet un nouveau lancement.

## Arrêter une session native

L'initiateur d'une session native, ou un détenteur de `stop_session` disposant d'un partage `metadata` sur le grant de session, l'arrête par `POST /api/v1/human/owned/sessions/{session_id}/stop` avec `{"version":1,"operation_id":"<uuid>"}` dans son contexte personnel ([API](../../api.md#arrêt-humain-dune-session-native--human-stop-of-a-native-session)). Une session a un seul STOP ; le redemander rend le même reçu. Un appelant qui ne peut pas l'arrêter reçoit `404 not_found`, comme pour une session absente. Un administrateur du tenant qui détient `stop_session` peut l'accorder à un membre ([guide identité](../identity/README.fr.md#activer-les-capacités-des-droits-humains)) ; le propriétaire de la session la partage avec `metadata`.

Seul un contexte personnel autorisé (credential local nominatif ou session OIDC native admise disposant de l'autorité requise) peut arrêter une session (`200` sur le gateway owned comme via le proxy dashboard) : un contexte d'administration est refusé `403 permission_denied`. En cas de refus, rien n'est demandé. Si le gateway répond `503 audit_unavailable`, rien n'a été demandé. Utiliser le STOP local d'urgence du broker sur l'hôte du broker ([contrôle de session](../../engineering/SESSION_CONTROL.fr.md#arrêter-une-session-native)).

**État actuel :** le STOP du gateway, la lecture `StopInbox` du broker, son relevé et le STOP local d'urgence existent avec des tests hors ligne ; l'arrêt d'un worker en cours sur un vrai runtime est `NOT_RUN`.

## Préparer et confirmer sur SQLite Legacy

> [!NOTE]
> **Historique (supprimé en V1) :** Les stores SQLite Legacy (formats 10 à 13), `--human-source-mode legacy`, `--audit-capacity-file`, `agentsandbox enable-legacy-session-prepare`, `agentsandbox human provision-legacy-session-target`, `agentsandbox human prepare-legacy-session` et `agentsandbox human confirm-legacy-session` ont été supprimés en V1 native. Les nouvelles installations initialisent une source owned neuve Store15/Store16 et suivent [Dashboard avec sources owned](#dashboard-avec-sources-owned) et [Provisionner une cible de session native](#provisionner-une-cible-de-session-native). Voir aussi [Identité](../identity/README.fr.md) et [SSO](../sso/README.fr.md).

Dans les installations pré-V1, le chemin SQLite Legacy imposait l'installation d'un marqueur distinct `control.legacy_session_prepare.genesis` sur une base au format 10–13, le provisionnement hors ligne d'une cible fixe et l'envoi de requêtes JSON CLI héritées de préparation/confirmation. Aucune de ces commandes ni de ces options legacy ne reste active en V1 ; conserver toute base historique 10–13 en archive en lecture seule plutôt que d'essayer de l'ouvrir avec un gateway owned natif V1.

La préparation, le lancement, la messagerie et le STOP natifs de session sont couverts sur Store15/Store16 par les suites natives unitaires et E2E (les anciens tests de migration legacy ont été retirés en V1 native). [Tests de session natifs](../../../src/audit/owned_session_tests.rs) · [Suite E2E native](../../../tests/v1_native_e2e.rs) · [Contrat de session](../../engineering/SESSION_CONTROL.fr.md) · [Gates de qualification](../../engineering/PRODUCTION_READINESS.md)
