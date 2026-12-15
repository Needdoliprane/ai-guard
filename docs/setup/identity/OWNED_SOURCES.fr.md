# Sources humaines possédées : identité locale et ressources

Initialiser une nouvelle installation SQLite locale dans l’environnement où le gateway s’exécutera. Choisir une destination absolue et encore inexistante sous un répertoire privé existant. Pour Compose, suivre le [guide d’installation locale](../local/README.fr.md) pour initialiser son volume.

```sh
agentsandbox human-sources initialize-native \
  --output-dir /absolu/prive/controle \
  --tenant-id tenant-a \
  --initial-operator-name 'Alice Exemple' \
  --initial-operator-organization 'Organisation Exemple'
```

La commande crée un Store15 et publie un registre privé de tenants et un manifeste de fermeture, sans fichiers de jetons techniques `runner`/`viewer` partagés ni enveloppe de credentials techniques. Les deux options d’opérateur initial, renseignées ensemble, provisionnent l’administrateur du tenant : le [guide d’identité](README.fr.md#créer-un-opérateur-nominatif-sur-un-store-sqlite-v1-neuf) liste les capacités par défaut et `--initial-operator-capabilities` enregistre à la place un ensemble exact et explicite, seul amorçage des capacités d’approbation. L’initialisation est attribuée à l’installateur déclaré `trusted_control` (attribution `declared`), jamais à un credential. Pour le CLI humain, fournir le chemin renvoyé dans `initial_operator.credential_file` à `--credential-file`.

Utiliser les chemins et la révision de contrôle renvoyés par l’initialiseur pour démarrer ou rouvrir la même installation. Conserver ses données à ces emplacements et utiliser ses paramètres HTTP, TLS serveur et de décision réels.

```sh
agentsandbox gateway --human-source-mode owned_sources \
  --tenants-file /absolu/prive/controle/tenants.json \
  --human-sources-manifest /absolu/prive/controle/closure/manifest.json \
  --human-control-config-revision 1
```

Fournir `--human-credentials-envelope`, `--runner-token-file` ou `--viewer-token-file` provoque un refus explicite fail-closed. Les registres de tenants owned (`tenants.json`) interdisent `runner_token_file` et `viewer_token_file` aussi bien pour SQLite (Store15/Store16) que pour MySQL.

Au démarrage, le gateway résout les quotas et politiques du registre privé, recalcule l’empreinte publique de configuration et vérifie séparément les liaisons physiques. Si le manifeste sélectionne OIDC, fournir ses options existantes `--oidc-config` et `--human-oidc-mapping-revision`. La révision positive de fermeture OIDC est distincte de la chaîne `mapping.revision`. Si le démarrage refuse la configuration ou les sources, préserver les fichiers et les commits connus.

Isoler toute copie SQLite restaurée et conserver le manifeste original, le journal et les preuves de sauvegarde. Le manifeste original reste lié à la source d’origine. Garder la copie hors service jusqu’à réconciliation de sa liaison physique et des claims en attente.

La [validation logicielle datée](../../engineering/evidence/2026-11-13/human-sources-operator/README.fr.md) couvre l’adoption historique et les deux lectures locales sur la source Linux ARM64 identifiée.

Employer le profil de présentation de confiance concordant :

```text
dashboard --shared-tenants --human-source-mode owned_sources
  --upstream http://gateway:8787 --front-dir /app/front
```

Conserver l'upstream interne et le répertoire statique réels de l'installation. Fournir `--viewer-token-file` est refusé fail-closed et aucun repli sur un fichier viewer n'existe. Le gateway reste l'autorité d'autorisation même si la présentation est mal configurée. Sur les routes du proxy API du dashboard, HEAD moderne est refusé avant vérification ou conversion en GET. La route de santé du gateway conserve GET/HEAD ; elle est distincte du diagnostic de contrôle.

Le credential admis est le bearer local privé déjà provisionné. Le premier GET `human identity` vérifie sa connexion ; aucun endpoint password/login n'est ajouté. Employer les [commandes identité/ressources existantes](README.fr.md#consulter-avec-le-cli), `--credential-file` privé et un contexte réellement reçu. Les lectures humaines de base comprennent `GET /api/v1/human/identity`, `GET /api/v1/human/resources`, `GET /api/v1/human/events`, `GET /api/v1/human/events/recent` et `GET /api/v1/human/admin/integrity` (exigeant un contexte d'administration muni de `ReadTenantMetadata` sur Store15 ou Store16). La liste récente renvoie les métadonnées. Sur SQLite natif Store15/16, la liste chronologique peut aussi lire le contenu d’une ressource autorisée. L'identité décrit la source authentifiante ; en présence d'autres sources tenants, `contexts_complete=false` signifie que leurs memberships restent inconnus. La sélection cross-source est refusée. La page de ressources porte son vrai `read_receipt` durable ; un candidat digest ne fournit ni identité, ni droit, ni reçu.

Pour le détail exact, utiliser `GET /api/v1/human/events/{id}?view=metadata` avec l’UUID canonique de l’événement en minuscules avec tirets et un contexte `X-AiGuard-Context` proposé par le contrôle. Cette lecture couvre les Stores SQLite owned 14 et 15. Elle applique les mêmes contrôles de source authentifiée, d’epoch d’autorisation et de droits de métadonnées que la liste, dont l’accès à la ressource de l’événement. Le succès renvoie une seule entrée de métadonnées et un `read_receipt` durable pour l’action d’audit `event`. Avec le gateway et le dashboard de la même version, ouvrir **Métadonnées** pour la ressource autorisée dans **Ressources**, puis **Détails** sur l’événement dans **Événements**.

**Vue 360°** s’ouvre en contexte d’administration et **Mon espace** en contexte personnel lorsque le catalogue indique `summary_read` comme accordé et disponible. La lecture utilise le Store 14 ou 15 local retenu avec le marqueur des droits humains et exige un audit durable. Avec `read_worker_registry` en contexte d’administration, la section workers affiche les états et les réservations durables. L’inventaire runtime est `unknown`. Avec ce même droit en administration, les sections quota et usage montrent les réservations durables et les allocations observées qui se terminent dans la période choisie. Avec `read_memberships`, la section utilisateurs compte les appartenances de l’organisation du contexte, sans nom. Le reçu de synthèse couvre toutes les sections.

La lecture récente du Journal porte seulement sur les métadonnées. Sa première page réussie scelle la position du direct : le Journal se met ensuite à jour en direct, en métadonnées, sans rejouer l’historique. Chaque lot reçu en direct laisse un reçu durable de lecture ; une attente sans événement n’en écrit pas. Une révocation du credential, de l’appartenance ou du contexte ferme le direct et retire les données affichées. Les curseurs des pages plus anciennes conservent leur sélection autorisée et leur borne descendante. L’interface affiche l’heure de lecture et le reçu réels de la dernière page lue.

Dans **Ressources**, choisir **Contenu**, puis **Exporter le contenu** pour télécharger les événements autorisés d’une ressource sur SQLite natif Store15/16. Le gateway vérifie le contexte courant et les permissions de métadonnées, contenu et export sur cette ressource. Il masque les valeurs sensibles persistées et transitoires. Chaque page porte un reçu durable et conserve la borne supérieure de séquence initiale. Le curseur est scellé pour sa sélection, sa taille de page et sa révision des droits. Après un refus ou une interruption, relire les accès et recommencer l’export. Si la rétention a archivé un préfixe, le serveur répond `409 archived_selection` et l’opérateur peut consulter les archives. Les autres profils de stockage owned annoncent `profile_unavailable` pour ces opérations.

La liste accepte `GET /api/v1/human/events?view=content&resource_kind=session&resource_id=<id>`. Le détail d’un événement accepte `GET /api/v1/human/events/<uuid-événement>?view=content`. Pour exporter, passer `resource_kind`, `resource_id` et `view=metadata` ou `view=content` à `GET /api/v1/human/export`. L’export des métadonnées exige les permissions de métadonnées et d’export.

Utiliser **Actualiser** pour relire les événements récents ; le direct repart de la nouvelle page. Le direct part seulement de la position scellée par la première page du Journal ou du dernier événement livré : un flux sans cette position est refusé `400 invalid_cursor`. Sur ce profil, les vues Ressources et Événements lisent donc à la demande au lieu de rejouer l’historique. Tant que la source retenue est occupée, une lecture du flux ne publie rien et se répète environ chaque seconde ; après dix lectures refusées de suite, le flux se termine par le dernier refus. Un verrou du propriétaire occupé donne `retry`, et le Journal rouvre le flux depuis la dernière position livrée, six fois au plus ; un défaut persistant garde `contact_operator`. Un refus (401/403) termine aussitôt le flux : le Journal retire ses lignes, reçus et positions, puis vos accès sont relus. Tout changement de la révision d’autorisation du tenant, y compris un changement délégué d’appartenance ou de partage pour un autre compte, termine chaque flux owned ouvert par `context_revoked`. Un changement d’identité que le gateway en service n’a pas fait (outil hors ligne) rend la source indisponible jusqu’au redémarrage par l’opérateur. Les changements délégués d’appartenance et de partage, la préparation, le lancement et la consigne de session attendent au plus 300 ms le verrou du propriétaire que les lectures tiennent un instant ; au-delà, ils répondent `retry` sans effet et la même opération peut être renvoyée. L’écriture d’une politique de sortie attend de la même façon et garde son refus `egress_policy_busy`. Un changement déjà validé peut encore répondre `retry` à sa vérification finale de la preuve : renvoyer la même opération rend alors son reçu d’origine. Les lectures OIDC vérifiées et l’admission OIDC initiale font encore une seule tentative. Un lot lu juste avant une révocation garde son reçu durable et n’est pas publié ; une révocation validée après la dernière vérification d’un lot publié est constatée à la lecture suivante, environ une seconde plus tard. Une demande explicite de contenu refusée reste une erreur avec retour explicite vers Ressources, sans repli silencieux metadata. Mettre à jour gateway et dashboard ensemble. La preuve logicielle datée en tête de ce guide conserve son périmètre d’origine de deux lectures.

Les méthodes connues non adoptées humaines, contrôle, workload, brokers, relais et OIDC, dont HEAD sur le détail d’événement et sur le flux, et un flux de contenu (`view=content`), renvoient 503 explicitement avant extracteurs legacy, corps ou Store. La santé consulte la mémoire du service. Ces lectures n’activent ni approbation, ni lancement, ni permission réseau, ni contrôle egress modernes.

Si OIDC est absent, les GET publics du statut et du profil CLI annoncent `enabled:false`. Avec le fournisseur HTTPS lié à Auth5, les requêtes directes au gateway, ou via le dashboard owned avec son proxy OIDC, peuvent lire `GET /auth/oidc/cli-profile` et ouvrir ou clore un ticket anonyme de connexion par `POST /auth/oidc/native-intent`. Le CLI lit `native_admission_available:false` et s’arrête avant de demander un ticket, de contacter le fournisseur ou d’ouvrir le navigateur. Si Auth5 est sélectionné sans fournisseur lié, les routes OIDC renvoient `503 identity_unavailable`. [Prévol du CLI natif](../sso/README.fr.md#vérifier-ladmission-du-cli-natif)

Le contexte d’administration local peut lire `GET /api/v1/human/workers` sur SQLite 14 et 15 avec `read_worker_registry`. L’identité annonce `worker_registry:"human_worker_registry_owned_v1"`. Chaque page porte un reçu durable de la source authentifiée. Le dashboard affiche la vue Workers autorisée et son heure de lecture. La route de fédération est indisponible sur ce profil. [Registre workers](../supervision/README.fr.md#profil-de-supervision-des-brokers-owned)

Le contexte d’administration local peut lire `GET /api/v1/human/admin/quota` et `GET /api/v1/human/admin/usage` lorsque le catalogue accorde et sert leurs opérations. **Quotas et usage** lit les plafonds et réservations durables, puis la page d’allocations terminales observées. Chaque section disponible affiche son heure de lecture et son reçu. Les allocations portent `billable:false`. Sans observation terminale, la durée reste inconnue.

**Utilisateurs** propose **Modifier** pour une autre appartenance existante si l’Administration dispose de `memberships_manage`. Le dashboard remet la modification au gateway configuré en sources possédées. En cas de réponse perdue, relisez vos accès puis choisissez **Reprendre la même modification**. Le reçu durable confirme le résultat. [Contrat du POST](../../api.md#changement-délégué-dappartenance--delegated-membership-change)

**Ressources** propose **Gérer les partages** pour une ressource liée par l’opérateur quand le contexte d’administration accorde et sert `grants_manage`. Après résultat inconnu, la relecture de vos accès permet de choisir **Réessayer la même opération** sous un contexte équivalent. Le reçu de la mutation confirme la révision du partage et la position d’audit. [Contrat des partages](../../api.md#partages-délégués--delegated-shares)

Le flux de contenu et les autres écritures d’administration via le dashboard restent exigés en V1.

Un mutex ou writer SQLite occupé chez A ne déclenche aucun SQL chez A lors de l'authentification/lecture de B. La propre source occupée renvoie503. Busy n'est ni absence ni mismatch permanent. Un mismatch physique/configuration/marqueur/incarnation réellement comparé conserve l'invalidation globale de l'owner. La revalidation physique couvre toujours l'union entière : syscall bloqué ou epoch Write partagé gardent leurs limites de disponibilité. L'index privé de candidats est borné avant accumulation à65536 entrées/16Mio de représentation ; le dépassement refuse toute publication complète. Ces bornes ne mesurent pas la RAM du processus.

Pour les lectures humaines adoptées, le runtime compare la vraie révision d'autorisation d'identité et le maximum de l'historique des bindings workload de sa propre source avant/après l'opération adoptée. Ces marqueurs couvrent les mutations d'identité et l'émission/rotation/révocation de bindings ; l'audit des lectures ne les déplace pas. Un mismatch comparé exige une reconstruction admission fermée. Ce n'est pas une génération universelle des writers : les writers HTTP d’identité/workload restent fermés, et une mutation brute du stockage voisin ne peut être détectée instantanément sans l'observer.

## Autorité opérateur nominative (suppression des credentials techniques runner/viewer partagés)

Les credentials techniques partagés `runner` et `viewer`, les enveloppes `technical-credentials.json`, `ReviewCredentialRegistry`, `owned_control`, `review_binding` et les anciennes routes techniques `/api/integrity`, `/api/v1/integrity` et `/control/api/v1/control/protocol` sont supprimés sur les gateways owned. Le contrôle de confiance agit par le binding broker owned (`broker_supervision_owned_v2`) et par des identités nominatives d'opérateur :

- **Intégrité d'audit** : `GET /api/v1/human/admin/integrity` avec un bearer opérateur nominatif et `X-AiGuard-Context` portant `Administration` + `ReadTenantMetadata` (Store15 et Store16).
- **Inspection et mutations de politique egress** : `POST /api/v1/egress/policies/{inspect,replace,revoke}` avec un bearer opérateur nominatif et `X-AiGuard-Context` portant `Administration` + `ApproveEgress` (mutations) ou `ApproveEgress | ReadTenantMetadata` (inspection), sur Store15 comme sur Store16.

Le serveur réserve son superviseur de cleanup avant builders/binds faillibles. Arrêt et Drop ferment admission humaine/contextes, arrêtent HTTP, observent les vrais joins HTTP, puis attendent usages blocking acceptés/en queue et epochs. Une erreur de drain reste un échec, avec l'erreur primaire de bind/serve éventuelle. Un drain non établi n'est jamais un succès ; les vrais handles d'usage/epoch restants retiennent owner et descripteurs. Terminaison du runtime/processus et panne d'hôte restent hors de cette garantie in-process.

Le `HumanApiClient.close()` local efface le token, annule les requêtes et écarte les réponses tardives. Il ne révoque pas le credential durable. Mutation moderne des credentials, découverte fraîche des memberships des autres sources et sessions/révocation SSO restent des exigences ouvertes. Arrêter les consommateurs et conserver configuration, bases, backups et preuves avant réconciliation ; ne jamais supprimer l'historique pour obtenir un démarrage vert.

<a id="owned-policy-a1-operator"></a>

## A1 : inspecter et préparer les opérations du registre de politiques

Les [preuves inspection et CLI interne](../../engineering/evidence/2026-11-14/owned-policy-inspection/README.fr.md) vérifient le parcours composé sur `45179db` ; le rapport reste historique et le serveur revérifie la mutation finale. Cette preuve logicielle locale ne qualifie ni client IA, modèle, worker ou filtrage réseau.

Utiliser `broker policy inspect` pour conserver le scope réel et les métadonnées de politique, puis préparer une requête localement depuis ce rapport. Les opérations de registre gardent la portée `policy_registry_only` ; l’inspection porte sur `policy_registry_metadata`. Un rapport, une politique durable ou un reçu `revoke_requested` ne prouvent ni approbation humaine, ni filtrage réseau, permis de connexion ou exécution worker/broker. Les [preuves logicielles A1 antérieures datées](../../engineering/evidence/2026-11-14/owned-egress-policy-api-cli/README.fr.md) conservent leur source et leur périmètre exacts ; elles ne qualifient ni une autre source ni un déploiement en production.

### Prérequis que ces commandes ne créent pas

Utiliser une installation owned initialisée, avec **vrai Store15 ou Store16**, union complète retenue et **credential opérateur nominatif** provisionné sur ce tenant avec une appartenance d'administration active détenant `ApproveEgress` (pour replace/revoke) ou `ApproveEgress` / `ReadTenantMetadata` (pour l'inspection). Les jetons techniques partagés `runner`/`viewer` et les jetons workload sont refusés. Ces commandes ne provisionnent ni compte, credential, Session ou worker et ne migrent rien. Ne pas fabriquer reçus ou lignes SQLite, ni utiliser les fixtures comme procédure d’installation. Sans ces vrais prérequis, s’arrêter ici et conserver les fichiers de l’installation.

Conserver le fichier de credential opérateur et les inputs draft/enveloppe complète privés (0600), hors workspace utilisateur, frontend et artefacts publics. Chaque sortie exige un parent privé (0700) déjà présent et une **destination neuve absente**. Séparer rapport et opération ; aucune opération ne peut être préparée dans son rapport, y compris via un alias physique de casse/Unicode. Les noms finaux sont bornés à 128 caractères ASCII alphanumériques/point/tiret/underscore, hors `.` et `..`. Chemins et ancêtres sont contrôlés sans suivre de liens arbitraires ; aucun fichier, mode ou répertoire existant n’est réparé silencieusement.

**Fixer d’abord les variables ci-dessous aux vraies origines non secrètes et chemins privés de l’installation.** `GATEWAY_ORIGIN` est une origine HTTPS ou HTTP loopback, sans credential URL, query, fragment ni chemin hors racine. `PRIVATE_OPERATOR_CREDENTIAL` désigne le fichier privé, jamais son contenu. `SESSION_ID`, si sélectionné, est le vrai UUID Session canonique non nul. Fournir `--context <CONTEXT_ID>` si l'opérateur détient plusieurs contextes d'administration correspondants.

### Inspecter un sélecteur de politique

Choisir l’une de ces alternatives, avec un `NEW_INSPECTION_DIR` neuf :

```sh
agentsandbox broker policy inspect --gateway "$GATEWAY_ORIGIN" --token-file "$PRIVATE_OPERATOR_CREDENTIAL" --tenant --output-dir "$NEW_INSPECTION_DIR"
```

```sh
agentsandbox broker policy inspect --gateway "$GATEWAY_ORIGIN" --token-file "$PRIVATE_OPERATOR_CREDENTIAL" --session "$SESSION_ID" --output-dir "$NEW_INSPECTION_DIR"
```

Exactement un flag `--tenant` ou `--session` est requis. L’inspection résout le contexte d'administration de l'opérateur via `GET /api/v1/human/identity` puis soumet un seul `POST /api/v1/egress/policies/inspect` muni de `X-AiGuard-Context` ; elle ne soumet ni remplacement ni révocation. Elle valide la réponse et revalide le credential privé autour de la requête et de la publication durable. Le succès n’affiche que version, kind, observed_at, historical:true et coverage:policy_registry_metadata. Ce n’est ni une lecture complète de politique ni une vue runtime courante.

Le rapport privé contient exactement quatre entrées : `request.json` (requête canonique du sélecteur), `metadata.json` (`version:1`, `kind:"policy_inspection"`, gateway et SHA-256 de requête/observation), `current.json` (observation canonique) et `owner.lock`. Les records sont 0600 et le répertoire 0700. Sa gateway est l’origine canonique validée **sans son unique slash de chemin racine** ; la réouverture exige cette forme exacte. Les métadonnées de l’opération A1 dérivée conservent leur normalisation d’origine existante. Le rapport n’accepte ni état pending ni reçu et ne peut pas servir de répertoire d’opération à apply/resume/status.

`current.json` conserve le vrai scope authentifié, le sélecteur demandé, un head explicitement absent ou présent, les métadonnées du plafond tenant pour Session, le flag courant de ressource d’identité et observed_at fourni par le contrôle. `session_resource` est une **chaîne** : `"not_applicable"` pour Tenant, sinon `"active"`, `"inactive"` ou `"absent"`. Les états du registre n’établissent ni éligibilité de l’intervalle ni droits effectifs ; le flag de ressource n’est pas un état runtime. Voir les [champs API exacts](../../api.md#owned-policy-inspection).

L’observation est datée, historique, non signée et modifiable par son propriétaire local. Les hashes corrèlent les octets locaux ; ils n’authentifient aucun droit et ne garantissent aucune fraîcheur. Source et audit checked sains sont requis, sans nouvel événement ou reçu d’audit par inspection. Une source inconnue, occupée ou endommagée ne devient jamais un head absent. Une autre opération peut modifier head ou namespace immédiatement après l’inspection.

### Rédiger un draft fermé et préparer localement

Un draft replace contient seulement version, action et policy. **Ceci est un modèle : remplacer les deux temps null par une fenêtre valide explicitement choisie en millisecondes Unix avant utilisation.** L’expiration suit le début ; l’horloge durable et les règles du contrôle restent l’autorité. Le tableau de destinations vide exprime une politique de registre deny-all, pas un accès réseau.

```json
{
  "version": 1,
  "action": "replace",
  "policy": {
    "not_before_ms": null,
    "expires_at_ms": null,
    "destinations": [],
    "max_destinations": 128,
    "max_resolution_ips": 16
  }
}
```

Un draft revoke ne porte ni policy ni fenêtre temporelle :

```json
{
  "version": 1,
  "action": "revoke"
}
```

Enregistrer le draft choisi dans un fichier privé, puis préparer une **nouvelle** opération :

```sh
agentsandbox broker policy prepare --inspection-dir "$NEW_INSPECTION_DIR" --input "$PRIVATE_DRAFT_JSON" --output-dir "$NEW_OPERATION_DIR"
```

La préparation est purement locale et retient le verrou du rapport jusqu’à sa fin. Elle copie origine, scope et sélecteur du rapport, emploie 0/0 **seulement pour un head explicitement absent**, conserve sinon les révision/époque exactes et génère un seul UUID pour cette nouvelle requête locale. Un remplacement peut utiliser un head présent `revoke_requested` avec son vrai CAS. Un remplacement Session exige ressource d’identité et plafond tenant actifs, puis copie les révision/époque/digest exacts du plafond. Revoke exige un head cible actif ; ressource ou plafond inactif/absent et fenêtre de l’ancienne politique ne bloquent pas la préparation locale du nettoyage. Autorité A1 finale, scope/CAS et contrôles d’horloge applicables restent obligatoires à la soumission. La révocation n’exige ni ressource Session/plafond tenant actif ni ancienne politique non expirée.

Le draft n’accepte ni `operation_id`, `scope`/`expected_scope`, `selector`, CAS, plafond, enveloppe request ou champ inconnu. Input borné à 66 560 octets ; requête canonique 65 536 ; observation du rapport, métadonnées/état local et reçu 4 096 chacun ; fichier token 4 096. Hashes, forme canonique, sélecteur et origine du rapport sont contrôlés ; rapport/draft/ancêtres sont revalidés autour de la publication. Un échec local ne répare, n’écrase ni ne supprime les preuves.

### Soumettre, lire l’historique local et reprendre explicitement

```sh
agentsandbox broker policy apply --operation-dir "$NEW_OPERATION_DIR" --token-file "$PRIVATE_OPERATOR_CREDENTIAL"
agentsandbox broker policy status --operation-dir "$NEW_OPERATION_DIR"
agentsandbox broker policy resume --operation-dir "$NEW_OPERATION_DIR" --token-file "$PRIVATE_OPERATOR_CREDENTIAL"
```

apply exige l’état initial préparé. Il retient le verrou local, revalide fichiers/credential, résout le contexte d'administration muni de `ApproveEgress` pour le tenant préparé, rend l’intention durable puis tente l’action préparée une fois via `POST /api/v1/egress/policies/{replace,revoke}`. La transaction A1 finale revérifie le principal nominatif, son appartenance, la capacité `ApproveEgress`, le scope et le CAS courant, ainsi que le plafond pour un remplacement Session. Aucune inspection cachée, surcharge origine/scope/CAS, relance automatique, nouvel UUID, redirect/proxy ou repli legacy. Le SDK garde ses bornes 15 s/requête et 3 s/connexion.

status est une preuve historique locale, pas une lecture du head serveur. Son JSON conserve operation_id, action, phase, attempts, last_error, receipt_present, pending_state et résumé receipt, avec historical:true et coverage:policy_registry_only. Phases : prepared, remote_outcome_unresolved et receipt_recorded ; attempts compte les intentions locales, pas les effets distants. Aucun credential, vrai scope, origine, DNS, chemin privé ou champ runtime_applied n’est affiché. Un record incomplet/unsafe reste une erreur, jamais un historique vide.

resume conserve exactement UUID et octets de requête. Il peut publier une transition locale pending déjà retenue et validée ; reopen/status ne la réparent jamais implicitement. Un reçu canonique corrélé à l’action déjà présent est revalidé/resynchronisé et retourné comme historique sans autre POST ni nouvelle observation serveur. Sinon resume résout le contexte opérateur nominatif et effectue au plus un POST de la même opération. Le travail accepté peut finir après perte de l’observateur ; ACK perdu, timeout, credential changé, erreur transport/réponse invalide ou publication/sortie locale ne prouvent aucun rollback. Préserver tous les records, y compris les preuves partielles/unresolved.

### Refus, observations périmées et compatibilité de l’enveloppe complète

| Refus | Action opérateur |
|---|---|
| Credential absent/invalide, capacité `ApproveEgress` / `ReadTenantMetadata` absente ou contexte non-administrateur | Vérifier le credential opérateur nominatif, l'appartenance d'administration active et ses capacités sur le tenant cible. |
| `egress_policy_session_resource_unavailable`, `egress_policy_tenant_ceiling_unavailable`, `egress_policy_revoke_requires_active_head` | Examiner l’observation retenue et l’action demandée. La préparation n’invente ni ressource, plafond ou head. |
| `egress_policy_scope_conflict` / `egress_policy_conflict` (409 A1 final) | Conserver rapport et opération inchangés. Aucune réparation, nouvelle lecture ou relance automatique d’une observation périmée. |
| `egress_policy_migration_required` | Préserver la source et utiliser l’initialisation native Store15 pour une nouvelle installation V1. |
| Busy/capacité/horloge/source/audit indisponible | Conserver les preuves et diagnostiquer le vrai refus. Busy local peut signifier un verrou détenu sur rapport/opération, jamais une absence. |
| Records locaux unsafe/modifiés/incomplets, sortie dans le rapport ou publication/affichage unresolved | Préserver les fichiers et éventuelles preuves de staging. Ne pas éditer les records, relâcher les contrôles de modes, supprimer un reçu ou réutiliser une destination pour forcer un succès. |

Si des faits courants sont nécessaires après conflit, demander une **nouvelle inspection explicite**, l’examiner, puis décider séparément d’une nouvelle préparation dans un nouveau répertoire. Cela ne réécrit ni ne résout une ancienne opération ambiguë ; conserver ses preuves et utiliser la reprise correspondante si nécessaire. Le serveur reste l’autorité même pour un rapport modifié par son propriétaire mais aux hashes cohérents. Les états des reçus décrivent le registre : `revoke_requested` ne constate aucune fermeture runtime. Les enveloppes d’erreur sont décrites dans le [contrat API](../../api.md#owned-policy-a1).

L’ancien parcours par enveloppe complète reste disponible lorsqu’une vraie requête A1 complète est déjà retenue :

```sh
agentsandbox broker policy prepare --gateway "$GATEWAY_ORIGIN" --input "$PRIVATE_FULL_INPUT_JSON" --output-dir "$NEW_OPERATION_DIR"
```

Cet input est l’enveloppe version1/action/request fermée existante avec UUID d’opération, expected_scope, sélecteur et CAS explicites (plus policy/plafond pour replace). Voir le [contrat de requête A1](../../api.md#owned-policy-a1). Utiliser uniquement les vrais faits contrôlés ; ni scope/CAS devinés, ni requête SQLite comme contournement utilisateur. `--gateway` et `--inspection-dir` sont mutuellement exclusifs. Une enveloppe complète n’est pas un draft et aucun parcours ne bascule silencieusement vers l’autre format d’input. Les répertoires d’opération existants restent compatibles avec apply/resume/status.

Les barrières FS utilisent les fichiers/verrous retenus et synchronisent fichiers, répertoire d’opération et parent ; elles ne prouvent pas une reprise physique après coupure de courant. Les limites de confiance UID/root existantes demeurent. Ni mutation de credential, lecture complète du contenu d’une politique, médiation/révocation réseau runtime, qualification fournisseur/worker/cluster ou ouverture des gates broker 3–13/relais 6–13 ne découlent de ce parcours. Les preuves de qualification restent liées à leur source et périmètre réels.
