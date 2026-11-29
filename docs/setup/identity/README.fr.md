# Accès local nominatif

[English](README.md) · [Configuration](../README.fr.md) · [Poste local](../local/README.fr.md) · [OIDC](../keycloak/README.fr.md)

Un compte local nominatif permet de consulter les ressources explicitement autorisées sans fournisseur d'identité. Son credential est distinct des clés techniques runner/viewer et de l'authentification Codex ou Claude. Appartenir à un tenant ne donne pas accès à toutes ses sessions. Ce guide couvre la maintenance du compte, la consultation et l'export ; le [registre d'ingénierie](../../engineering/CURRENT_STATE.md) distingue implémentation et qualification.

<a id="native-sqlite-v1"></a>

## Créer un opérateur nominatif sur un Store SQLite V1 neuf

Utiliser le même binaire de confiance pour l’initialisation, le gateway
et le CLI. Choisir un répertoire parent privé existant, possédé par votre
compte en mode `0700`, et une destination absolue encore libre sous ce
parent. Remplacer le nom, l’organisation et les chemins d’exemple.
Utiliser une politique approuvée pour le gateway, par exemple le fichier
`policies/default.json` de la distribution.

```sh
AIGUARD_BIN="/absolute/path/to/agentsandbox"
AIGUARD_PRIVATE="/absolute/private/ai-guard"
AIGUARD_INSTALLATION="$AIGUARD_PRIVATE/v1-local"
AIGUARD_POLICY="/absolute/path/to/policies/default.json"

"$AIGUARD_BIN" human-sources initialize-native \
  --output-dir "$AIGUARD_INSTALLATION" --tenant-id local \
  --initial-operator-name "Alice" --initial-operator-organization "engineering"

"$AIGUARD_BIN" gateway --listen 127.0.0.1:8787 --jev-backend rust-rules \
  --human-source-mode owned_sources \
  --tenants-file "$AIGUARD_INSTALLATION/tenants.json" \
  --human-sources-manifest "$AIGUARD_INSTALLATION/closure/manifest.json" \
  --human-credentials-envelope "$AIGUARD_INSTALLATION/technical-credentials.json" \
  --human-control-config-revision 1 --policy "$AIGUARD_POLICY"
```

Après une initialisation réussie, le gateway au premier plan ouvre
l’installation publiée. Dans un second terminal, reprendre les variables
`AIGUARD_BIN` et `AIGUARD_INSTALLATION`, puis vérifier l’identité.

```sh
"$AIGUARD_BIN" human identity --gateway http://127.0.0.1:8787 \
  --credential-file "$AIGUARD_INSTALLATION/closure/initial-operator/credential"
```

Pour contrôler hors ligne le nouveau registre des clients, exécuter
`ai-guard-diagnose --tenants-file "$AIGUARD_INSTALLATION/tenants.json"`.
Utiliser `--oidc-config` pour examiner une configuration SSO.

Après un arrêt ordinaire, redémarrer avec les mêmes arguments du gateway.
Conserver le répertoire en cas de refus ou d’interruption. L’initialiseur
refuse une destination existante ou partielle en préservant son contenu.
[Sauvegarde et restauration](../human-sources-maintenance/README.fr.md#v1-backup-restore)

L’initialiseur affiche des chemins et la révision du contrôle. Lire le
credential privé via `--credential-file` ou le formulaire nominatif de
confiance. Par défaut, le compte initial est l’administrateur du tenant :
une appartenance locale avec `read_metadata`, `read_content`,
`read_tenant_metadata`, `manage_memberships`, `manage_grants`,
`read_broker_registry`, `read_worker_registry`, `read_memberships`,
`read_configuration`, `launch_session`, `send_session_message` et
`stop_session` (que l’administrateur détient pour pouvoir l’attribuer à
d’autres membres) et `settle_execution`. `human identity` propose un contexte
personnel (`read_metadata`, `read_content`, `launch_session`,
`send_session_message`, `stop_session`) et un contexte d’administration avec
les treize. `--initial-operator-capabilities` enregistre
à la place un ensemble exact et explicite de capacités connues, séparées par
des virgules (par exemple
`read-metadata,launch-session,approve-launch,approve-egress`) ; une valeur
inconnue ou un ensemble vide est refusé. C’est le seul moyen d’accorder
`export`, `approve-launch` ou `approve-egress` à l’installation : sur les
formats natifs, seul un titulaire peut déléguer une capacité d’approbation,
donc sans elles dans cet ensemble personne ne pourrait jamais approuver un
lancement ou une sortie réseau. Le rapport et
`closure/initial-operator/receipt.json` affichent l’ensemble de
l’appartenance inscrite. L’initialisation est attribuée à l’installateur
déclaré `trusted_control` de cette installation et de l’UID local
effectif : son attribution est `declared`, jamais un credential, et aucun
parcours d’authentification ne produit cet acteur. La création en ligne
d’autres comptes et credentials depuis le dashboard n’est pas encore
disponible. La liste des ressources reste vide tant qu’aucune ressource
n’est explicitement autorisée ; le parcours de session exige en outre une
cible de lancement autorisée. La recette datée couvre le démarrage SQLite
en loopback, la connexion et la réouverture de la même source sur macOS
ARM64 ; elle précède cet administrateur par défaut et l’attribution
`trusted_control`. [Validation](../../engineering/VALIDATION.md#28-novembre-2026--démarrage-sqlite-natif-et-connexion-locale-après-redémarrage)

Pour le parcours en conteneurs, le premier démarrage utilise
`up --initialize-new` avec le nom et l’organisation de l’opérateur,
un projet neuf et un volume vide. Le credential privé de l’hôte se
trouve dans `native-local/credential` sous la configuration choisie.
Docker et Podman gardent leurs propres qualifications.
[Guide Compose local](../local/README.fr.md#créer-la-configuration-de-la-pile)

## Maintenance historique des identités

Les procédures suivantes de préparation, de provisionnement hors ligne et
de lecture des registres visaient les binaires et formats antérieurs à V1.
Elles conservent la provenance de l’ancien profil
[sources possédées](../../engineering/evidence/2026-11-13/human-sources-operator/README.fr.md) et de son
[parcours d’adoption](../human-sources-maintenance/README.fr.md#adopter-les-sources-humaines-existantes).
Pour une installation neuve, reprendre le [parcours SQLite V1](#native-sqlite-v1).

### Préparer le stockage et l'autorité

**Historique.** Cette préparation par migration concerne les binaires et formats antérieurs à V1. Les commandes de migration ne font plus partie du CLI V1.

Utiliser le même binaire Rust de confiance que le gateway, un répertoire de contrôle privé et la base déjà liée au tenant. Ne pas copier cette base dans un worker ni monter le socket moteur dans le gateway. Arrêter gateway, brokers et redémarrages automatiques avant la maintenance. `--confirm-control-stopped` est une attestation opérateur, pas un mécanisme de fencing. Une réouverture ordinaire ne restaure pas l'autorité d'exécution.

Ces exemples partent d'une base existante en schéma4. Remplacer chemins et tenant par les valeurs réelles de l'installation. `--tenant-id` vérifie son binding existant ; il ne choisit pas le périmètre d'un utilisateur distant. Pour une base plus ancienne, appliquer chaque étape exacte de la [procédure de migration](../broker/README.fr.md), avec une nouvelle sauvegarde vérifiée à chaque étape.

```sh
AIGUARD_BIN="/chemin/absolu/vers/agentsandbox"
AIGUARD_DATA="/chemin/prive/ai-guard/audit.sqlite"
AIGUARD_TENANT="tenant-configure"
AIGUARD_PRIVATE="/chemin/prive/ai-guard"
"$AIGUARD_BIN" migrate-control \
  --data "$AIGUARD_DATA" --tenant-id "$AIGUARD_TENANT" \
  --backup "$AIGUARD_PRIVATE/avant-acces-humain-v5.sqlite" \
  --target-version 5 --max-events 100000 --confirm-control-stopped
```

Le schéma5 ajoute le protocole d'audit durable des lectures humaines. Modifier `user_version` manuellement ne remplace pas la migration. Mettre à jour tous les lecteurs ensemble : les anciens binaires refusent les nouveaux schémas. Aucun downgrade, restauration, activation ou compte n'est créé automatiquement. Provision, resume-provision et apply acceptent les schémas4–10 validés avec supervision inactive ; les lectures HTTP humaines ordinaires prennent en charge5–10 et renvoient `migration_required` avant leur audit sur une base plus ancienne. La lecture du registre brokers et sa nouvelle capacité exigent7. Le [guide workload](../workloads/README.fr.md#activer-la-lecture-nominative-du-registre-brokers) décrit5→6→7, y compris pour une base préparée en5 par `setup prepare`.

Pour une base appartenant à un conteneur, exécuter la maintenance avec l'UID/GID du contrôle sur son volume existant, après arrêt de tous les autres consommateurs. Le CLI hôte ne peut pas supposer qu'il possède un volume Docker Desktop. Le conteneur ponctuel n'a besoin que de ce volume et de son image de confiance, sans socket, credential runner, secret fournisseur ou réseau. Conserver l'identité du projet Compose et de son volume ; ne pas initialiser une autre base pour contourner une migration refusée.

Pour l'installation Docker standard, relever `.Name` du montage `/data` existant sur le gateway arrêté avec `docker inspect`. Construire l'image de contrôle à jour puis relever son ID immuable avec `docker image inspect --format '{{.Id}}' agentsandbox-control:local` ; le gateway arrêté peut encore désigner une ancienne image. Définir les valeurs réelles ci-dessous, sans deviner le nom du volume. Ces commandes utilisent une base schéma4 existante et conservent les deux conteneurs ponctuels. Leurs noms et chemins de sauvegarde/sortie doivent être neufs ; le sous-shell s'arrête au premier échec :

```sh
AIGUARD_CONTROL_IMAGE_ID="sha256:identifiant-image-controle-a-jour-inspectee"
AIGUARD_AUDIT_VOLUME="volume-audit-existant-inspecte"
(
set -eu
docker volume inspect --format '{{.Name}}' "$AIGUARD_AUDIT_VOLUME"
docker run --name ai-guard-offline-human-v5 --pull never \
  --user 1000:1000 --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --cpus 1 --memory 384m --memory-swap 384m --pids-limit 128 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
  --mount "type=volume,source=$AIGUARD_AUDIT_VOLUME,target=/data,volume-nocopy" \
  "$AIGUARD_CONTROL_IMAGE_ID" migrate-control --data /data/audit.sqlite \
  --tenant-id "$AIGUARD_TENANT" --backup /data/before-human-access-v5.sqlite \
  --target-version 5 --max-events 100000 --confirm-control-stopped
docker run --name ai-guard-offline-human-alice --pull never \
  --user 1000:1000 --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --cpus 1 --memory 384m --memory-swap 384m --pids-limit 128 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
  --mount "type=volume,source=$AIGUARD_AUDIT_VOLUME,target=/data,volume-nocopy" \
  "$AIGUARD_CONTROL_IMAGE_ID" human provision --data /data/audit.sqlite \
  --tenant-id "$AIGUARD_TENANT" --name Alice --organization engineering \
  --output-dir /data/human-alice --max-events 100000 --confirm-control-stopped
)
```

Contrôler chaque résultat avant de continuer ; préserver les preuves d'échec et reprendre seulement la préparation exacte correspondante. L'entrypoint de l'image standard est le CLI Rust. Pour Podman, utiliser le même compte/autorité et les commandes `podman` sur son propre volume existant, avec qualification distincte du mapping UID. Copier uniquement `/data/human-alice/credential` depuis le conteneur de provisioning conservé vers une **nouvelle destination hôte privée** de l'utilisateur avec `docker cp` sans `--archive`, puis vérifier propriétaire/mode0600. Ne pas afficher le contenu ni distribuer les reçus opérateur. Ne pas exécuter ensuite le provisioning hôte sur une autre base : les deux parcours de maintenance sont alternatifs.

### Créer le compte et conserver sa reprise

**Historique.** Ce provisionnement hors ligne concerne les anciens schémas. Le premier compte du Store V1 neuf s’inscrit avec `human-sources initialize-native`.

Le parent de sortie doit déjà être privé (`0700`). Choisir un nouveau répertoire ; la commande refuse d'écraser ou d'adopter un répertoire existant.

```sh
"$AIGUARD_BIN" human provision \
  --data "$AIGUARD_DATA" --tenant-id "$AIGUARD_TENANT" \
  --name "Alice" --organization "engineering" \
  --output-dir "$AIGUARD_PRIVATE/human-alice" \
  --max-events 100000 --confirm-control-stopped
```

La commande prépare les fichiers privés `credential`, `recovery.json` et `completion.json`. Elle génère un credential aléatoire sans l'afficher. Compte, binding du credential et membership initial sont validés dans une transaction avec leur audit. La sortie présente des identifiants et chemins, jamais le credential. Les capacités initiales sont lecture des métadonnées, lecture du contenu et export ; les grants de ressources restent nécessaires. `--capabilities read-metadata` permet de limiter ce choix.

Après une interruption ou un résultat ambigu, préserver exactement la préparation et la base, puis reprendre :

```sh
"$AIGUARD_BIN" human resume-provision \
  --data "$AIGUARD_DATA" --tenant-id "$AIGUARD_TENANT" \
  --output-dir "$AIGUARD_PRIVATE/human-alice" \
  --max-events 100000 --confirm-control-stopped
```

La reprise vérifie namespace, empreinte du credential, chemins, fichiers et identités d'opérations conservés. Elle ne remplace pas une préparation manquante et ne renouvelle pas le credential. Protéger les reçus comme des données de contrôle. Transmettre uniquement son credential à l'utilisateur par votre canal privé, sans distribuer toute la préparation opérateur. Son fichier doit rester `0600` sous un parent privé, hors du projet exécuté.

### Autoriser explicitement les ressources

**Historique.** Les commandes hors ligne ci-dessous concernent les anciens schémas. Sur V1, le compte initial est l'administrateur du tenant (voir plus haut), et chaque accès à une ressource exige ses propres droits.

Les anciennes sessions ne sont pas automatiquement attribuées au nouveau compte. L'opérateur de confiance lie une session, sandbox, agent ou projet connu à une organisation et à un propriétaire humain. Des partages peuvent donner séparément métadonnées, contenu et export. Un nom affiché, un projet correspondant ou un membership ne prouvent ni auteur ni autorisation.

`human apply --data ... --tenant-id ... --mutation-file ... --confirm-control-stopped` lit un objet JSON privé avec `version`, un nouvel `operation_id` et un `change` typé. Un champ `actor` est refusé : l'autorité opérateur vient du filesystem de contrôle vérifié et de l'UID effectif. Les changements sont `account`, `credential`, `membership` ou `resource_grant`, avec révision précédente attendue et révision suivante du record. Le premier binding d'une ressource historique appartient au contrôle de confiance. Un replay exact conserve identifiant et contenu ; changer le sens exige un nouvel identifiant. Le [modèle d'identité typé](../../../src/identity/types.rs) définit les champs complets.

Pour le premier binding d'une session, enregistrer ce **modèle** dans un nouveau fichier JSON privé0600 sous le parent privé. Remplacer chaque `<...>` : l'opération utilise un nouvel UUID canonique minuscule non nul, la session doit déjà être connue de ce tenant et les deux UUID du propriétaire viennent du résultat de son provisioning. L'organisation correspond à son membership. Cet exemple ne partage rien avec d'autres personnes.

```json
{
  "version": 1,
  "operation_id": "<nouvel-uuid-operation>",
  "change": {
    "action": "resource_grant",
    "expected_revision": 0,
    "grant": {
      "version": 1,
      "tenant_id": "<tenant-configure>",
      "organization_scope": "engineering",
      "resource": {"kind": "session", "resource_id": "<session-connue>"},
      "owner": {
        "kind": "human_local",
        "installation_id": "<uuid-installation-du-compte>",
        "account_id": "<uuid-compte>"
      },
      "revision": 1,
      "active": true,
      "shares": []
    }
  }
}
```

```sh
"$AIGUARD_BIN" human apply \
  --data "$AIGUARD_DATA" --tenant-id "$AIGUARD_TENANT" \
  --mutation-file "$AIGUARD_PRIVATE/grant-session-alice.json" \
  --max-events 100000 --confirm-control-stopped
```

Désactiver compte, credential, membership ou grant par une nouvelle mutation auditée, en conservant son identité et en augmentant sa révision. Pour ce grant resté en révision1, la révocation utilise un nouvel UUID d'opération, `expected_revision:1`, grant `revision:2` et `active:false`, avec mêmes tenant, organisation, ressource et propriétaire. Un conflit de révision est un refus : examiner le record opérateur conservé plutôt que deviner. Ne pas modifier directement les projections ou réutiliser le credential d'une autre personne. Après changement de droits, reprendre un contexte actuellement proposé. Créer un compte ne lance aucun worker et ne délègue pas le rôle runner.

### Autoriser la lecture nominative du registre brokers

**Historique.** Cette procédure prépare les anciens schémas. L’initialisation V1 inclut le catalogue natif.

`read_broker_registry` est une capacité d'administration distincte sur les métadonnées d'infrastructure de tout le tenant authentifié. Elle n'expose ni contenus de ressources, ni grants brokers bruts, ni credentials, ni inventaire workers, ni export. `read_tenant_metadata` conserve son filtre d'organisation. Les anciens memberships, un nom d'administrateur ou un rôle IdP n'acquièrent jamais automatiquement ce nouveau droit.

Effectuer d'abord la [migration explicite vers7](../workloads/README.fr.md#activer-la-lecture-nominative-du-registre-brokers), tous consommateurs arrêtés. Sur schéma7 validé avec supervision inactive, l'opérateur de confiance du système de fichiers peut créer un **nouveau** lecteur local avec cette seule capacité :

```sh
"$AIGUARD_BIN" human provision \
  --data "$AIGUARD_DATA" --tenant-id "$AIGUARD_TENANT" \
  --name "Lecteur infrastructure" --organization "engineering" \
  --capabilities read-broker-registry \
  --output-dir "$AIGUARD_PRIVATE/human-infrastructure-reader" \
  --max-events 100000 --confirm-control-stopped
```

Remplacer `100000` par la limite réelle de l'installation si différente. Avec une politique explicite d'audit humain, transmettre aussi le même `--audit-capacity-file` qu'aux autres commandes d'identité hors ligne. Les capacités de création par défaut restent `read-metadata,read-content,export` ; la nouvelle option n'est jamais implicite. La demander avant7 échoue avant création du répertoire de préparation. `resume-provision` peut rejouer une ancienne préparation exacte après migration sans ajouter de grant ni renouveler son credential.

Pour un compte local ou OIDC **existant**, utiliser `human apply` avec son véritable membership. Le JSON fermé suivant est un **modèle pour un membership actuellement en révision1 possédant seulement `read_metadata`**. Remplacer tous les paramètres, conserver principal, tenant, organisation et ID exacts, ainsi que toutes les capacités existantes encore voulues. Pour une autre révision, employer son véritable `expected_revision` et sa révision suivante :

```json
{
  "version": 1,
  "operation_id": "<nouvel-uuid-operation>",
  "change": {
    "action": "membership",
    "expected_revision": 1,
    "membership": {
      "version": 1,
      "membership_id": "<uuid-membership-existant>",
      "principal": {
        "kind": "human_local",
        "installation_id": "<uuid-installation-existant>",
        "account_id": "<uuid-compte-existant>"
      },
      "tenant_id": "<tenant-configure>",
      "organization_scope": "engineering",
      "revision": 2,
      "active": true,
      "capabilities": ["read_metadata", "read_broker_registry"]
    }
  }
}
```

Pour OIDC, la même position `principal` vaut `{"kind":"human_oidc","issuer":"<issuer-exact-approuve>","subject":"<subject-verifie>"}`. Conserver les octets du principal existant : changer principal ou organisation d'un membership est refusé. Un premier membership utilise `expected_revision:0` et `revision:1`, après création de son compte. Enregistrer la mutation relue dans un nouveau fichier privé0600, sans champ `actor` :

```sh
"$AIGUARD_BIN" human apply \
  --data "$AIGUARD_DATA" --tenant-id "$AIGUARD_TENANT" \
  --mutation-file "$AIGUARD_PRIVATE/broker-reader-membership.json" \
  --max-events 100000 --confirm-control-stopped
```

Seuls le contrôle de confiance authentifié ou cette autorité hors ligne vérifiée peuvent introduire ou réactiver ce droit tenant-wide. Un administrateur d'organisation possédant `manage_memberships` peut le conserver sur un membership déjà actif, le garder dormant sur un membership inactif, le retirer ou désactiver le membership dans ses droits existants. Il ne peut ni l'ajouter, ni le restaurer après retrait, ni réactiver un membership inactif qui le porte, pour lui-même ou autrui. Ne pas créer un second membership pour changer son principal/organisation immuable ou contourner cette frontière. OIDC exige aussi le plafond explicite sur claims vérifiés décrit dans le [guide SSO](../sso/README.fr.md#activer-explicitement-la-lecture-du-registre-brokers).

Après réouverture des services de contrôle voulus, se connecter normalement et choisir un contexte **administration** actuellement proposé contenant `read_broker_registry`. Le dashboard propose **Brokers** et **Brokers enregistrés du tenant.** ; un contexte possédant cette seule capacité ouvre directement cette vue. Il ne lit automatiquement ni ressources, ni événements, ni export, ni leur flux SSE. Il n'existe ni `human brokers` ni commande brokers dans le CLI SSO au premier plan ; utiliser le dashboard ou le [contrat HTTP humain](../../api.md#registre-brokers-humain--human-broker-registry). Ne jamais saisir une clé runner dans le navigateur.

Le tableau et **Détails du broker** montrent heure d'évaluation serveur, incarnation courante, révisions d'autorisation/heartbeat, autorités déclarées, dernière réception, expirations et reçu durable. **Bail courant** signifie que le bail enregistré est courant ; cela ne prouve pas un worker en fonctionnement. **Heartbeat d’une ancienne incarnation** conserve la dernière déclaration reçue sans l'attribuer à la nouvelle incarnation. Une page vide réussie signifie aucune ligne enregistrée à cette position et heure d'évaluation, jamais une activité runtime nulle. Les lignes proviennent des vraies opérations d'enregistrement/heartbeat du contrôle décrites dans le [guide workload](../workloads/README.fr.md#autoriser-un-broker-et-interpréter-son-heartbeat), sans événement synthétique ni édition manuelle de SQLite.

La pagination est live, avec au plus100 lignes et256Kio par réponse ; le dashboard en demande25. Les lignes peuvent changer entre pages, sans total ni snapshot. Conserver le curseur opaque exact, le contexte, la version d'autorisation et la limite. Le serveur borne une traversée à1000pages/16Mio dans la durée absolue du contexte, au plus300secondes. Ce n'est pas un crédit d'audit renouvelable.

**Actualiser** relit la vue sélectionnée. L'actualisation automatique est déclenchée au plus toutes les30secondes lorsque Brokers est visible ; latence réseau, files d'attente, navigateur suspendu ou contrôle déconnecté peuvent prolonger l'attente. Ce n'est ni un délai de réponse ni une borne de retrait des droits. Un403 retire lignes, détails et curseurs et propose **Relire mes accès**. Changer de contexte, quitter Brokers ou se déconnecter annule ses lectures et retire sa page ; les réponses tardives ne peuvent repeupler l'ancienne vue.

Chaque page, même vide, exige un reçu durable dans les budgets humains existants du tenant/principal. Autorisation, projection bornée et reçu sont engagés dans une transaction Store ; la route réauthentifie avant publication. Le reçu constate la lecture, sans prouver livraison, exécution ou checkpoint signé externe. Une panne d'audit ne rend aucune page. Un503 `migration_required` exige la migration hors ligne ; un429 `audit_read_budget_exhausted` avec `contact_operator` exige une intervention, pas des retries périodiques. Le dashboard conserve la dernière page datée/périmée et arrête les lectures automatiques, même après changement de visibilité ou resélection. Préserver base, politique et reçus, examiner occupation/réserves puis réparer la cause. Après intervention, **Relire après intervention de l’opérateur** permet une tentative explicite ; seul un succès courant permet de reprendre l'actualisation. Les pannes temporaires de capacité/transport restent distinctes. Ne jamais supprimer l'audit, renouveler les credentials ou réinitialiser le stockage pour récupérer de la capacité.

Cette vue ne qualifie ni transport multi-brokers, ni fédération, ni agrégation workers/sessions, ni complétude runtime, ni capacité100, ni release production. Elle ne change aucun contrat de quota ou facturation : l'allocation reste non facturable et l'usage non observé reste inconnu. Consulter les preuves d'ingénierie pour la portée réelle de validation des sources correspondantes.

## Capacité des contextes humains

Le gateway réserve une part fixe de son registre de contextes humains à chaque tenant déclaré et validé dans sa configuration de confiance. Le total reste limité à 4096 contextes vivants. Avec deux tenants configurés, chacun dispose de 2048 places ; la part d'un tenant inactif n'est pas prêtée à un autre. Pour `N` tenants, chaque part vaut `4096 / N` arrondi à l'entier inférieur, avec une place supplémentaire pour chacun des premiers `4096 % N` identifiants de tenants dans l'ordre trié. Une configuration vide, dupliquée, invalide ou de plus de 4096 tenants est refusée. Une requête ne peut pas inscrire un tenant inconnu.

La limite existante de 64 contextes continue à s'appliquer à un même principal ou credential, tous tenants confondus. Renouveler le credential ne donne pas 64 nouvelles places à ce principal. Appartenances, modes personnel/administration et permissions restent établis par l'autorisation Rust ; un header ou un champ JSON ne permet pas de choisir librement un tenant. La part d'un tenant ne garantit pas 64 contextes à chacun de ses utilisateurs.

Si certains contextes autorisés ne peuvent obtenir une place, la réponse d'identité peut rendre les contextes disponibles avec `contexts_complete=false`. Ils restent utilisables selon leurs permissions : la part de A pleine ne masque pas un contexte B disponible pour une personne membre des deux tenants. Un résultat partiel n'est pas un inventaire complet des appartenances et ne signifie ni absence d'activité ni perte de droits. Si la capacité empêche tout contexte pour cette identité, la route renvoie 429 `capacity_exhausted` avec `retry_action:"retry"`. Attendre l'expiration ou demander à un administrateur autorisé de retirer les appartenances inutiles, puis relire l'identité. Les pannes d'authentification et d'audit gardent leurs erreurs propres ; en particulier, un credential local révoqué renvoie 401 `identity_revoked` avec `authenticate`.

Les contextes durent toujours au plus 300 secondes, dans la limite de la preuve d'authentification. Relire l'identité ne renouvelle pas un binding existant : son identifiant, sa version d'autorisation et son expiration restent identiques. Expiration, révocation, revalidation des lectures et curseurs chiffrés conservent leur comportement. Ne jamais renouveler les credentials, réinitialiser le stockage ou supprimer l'audit pour récupérer de la capacité.

Cette répartition porte seulement sur le registre de contextes humains en mémoire du gateway. Elle ne réserve ni CPU, ni ingress, ni I/O Store, ni capacité de transactions OIDC et ne promet ni débit, ni latence, ni disponibilité globale du SSO ou du cloud. Le [registre d'ingénierie](../../engineering/CURRENT_STATE.md) conserve source, tests et qualification restante ; ce guide ne constitue pas une preuve de réussite.

## Consulter avec le CLI

Sur le gateway démarré, utiliser l’origine du service et le fichier du credential nominatif. Pour Compose, reprendre le fichier `native-local/credential` sous la configuration hôte. HTTPS est vérifié. En HTTP local, utiliser une adresse IP loopback littérale comme `127.0.0.1`. Le client désactive les proxies ambiants, les redirections et les reprises automatiques.

Pour un gateway HTTPS signé par une AC privée approuvée, ajouter `--gateway-ca-file /chemin/absolu/approuve/gateway-ca.pem` à chaque commande `human identity`, `resources`, `events`, `export` et `resume-export`. Employer un bundle PEM public vérifié ne contenant que des certificats, au plus 65536 octets et 8 certificats, dans un répertoire protégé. Un fichier privé `0600` ou une projection en lecture seule `0444` est pris en charge ; alias modifiables, liens, propriétaires/ancêtres non fiables et ACL non prises en charge sont refusés. Ce bundle remplace les racines intégrées du seul client gateway, avec contrôle de chaîne, SAN et validité conservé. Sans l'option, la confiance WebPKI intégrée existante reste inchangée. L'option exige HTTPS et ne change ni confiance système, ni navigateur, ni fournisseur OIDC.

```sh
AIGUARD_GATEWAY="https://approved-gateway.example.invalid"
AIGUARD_GATEWAY_CA="/chemin/absolu/approuve/gateway-ca.pem"
AIGUARD_CREDENTIAL="$AIGUARD_INSTALLATION/closure/initial-operator/credential"
"$AIGUARD_BIN" human identity \
  --gateway "$AIGUARD_GATEWAY" --gateway-ca-file "$AIGUARD_GATEWAY_CA" \
  --credential-file "$AIGUARD_CREDENTIAL"
```

Remplacer cette origine d'exemple non fonctionnelle et le chemin d'AC par les valeurs approuvées par l'opérateur. Le CLI charge un snapshot immuable de confiance par invocation ; remplacer le fichier ne change pas une commande en cours. Un export conservé lie les octets exacts du bundle, en plus du gateway, du credential et du contexte. Garder les mêmes octets pour `resume-export`, même si le bundle passe dans un autre chemin vérifié. Un bundle modifié exige un nouvel export explicite vers une destination neuve ; préserver la préparation non résolue. `gateway CA configuration is invalid or unavailable` demande de corriger fichier ou PEM avant de réessayer. `--gateway-ca-file requires an HTTPS gateway origin` indique un transport incompatible. Un refus de connexion/TLS ne désactive jamais la vérification et ne bascule vers aucune autre source de confiance.

```sh
AIGUARD_GATEWAY="http://127.0.0.1:8787"
AIGUARD_CREDENTIAL="$AIGUARD_INSTALLATION/closure/initial-operator/credential"
"$AIGUARD_BIN" human identity \
  --gateway "$AIGUARD_GATEWAY" --credential-file "$AIGUARD_CREDENTIAL"
```

Recopier un identifiant exact de contexte proposé. Le contrôle déduit tenant, organisation, mode et capacités de l'identité authentifiée. Un contexte n'authentifie pas son porteur. Les modes personnel et administration sont distincts ; l'administration n'est proposée que si autorisée. La durée maximale d'un contexte est300secondes, sans renouvellement implicite.

```sh
AIGUARD_CONTEXT="identifiant-exact-propose-par-human-identity"
"$AIGUARD_BIN" human resources \
  --gateway "$AIGUARD_GATEWAY" --credential-file "$AIGUARD_CREDENTIAL" \
  --context "$AIGUARD_CONTEXT" --limit 25
```

Utiliser un véritable identifiant de ressource retourné et choisir explicitement métadonnées ou contenu :

```sh
AIGUARD_SESSION="identifiant-session-autorisee"
"$AIGUARD_BIN" human events \
  --gateway "$AIGUARD_GATEWAY" --credential-file "$AIGUARD_CREDENTIAL" \
  --context "$AIGUARD_CONTEXT" --resource-kind session \
  --resource-id "$AIGUARD_SESSION" --view metadata --limit 25
"$AIGUARD_BIN" human export \
  --gateway "$AIGUARD_GATEWAY" --credential-file "$AIGUARD_CREDENTIAL" \
  --context "$AIGUARD_CONTEXT" --resource-kind session \
  --resource-id "$AIGUARD_SESSION" --view metadata \
  --output-dir "$AIGUARD_PRIVATE/export-session-alice"
```

La pagination utilise le `next_cursor` opaque exact et une sélection inchangée ; une page ne donne pas le total. Chaque lot restitué exige son reçu nominatif durable, preuve de l'enregistrement par le contrôle, pas de réception ou de vérification complète de la chaîne d'audit. Les métadonnées excluent commandes, prompts/résultats et motifs libres des décisions ; le contenu exige un droit distinct. L'export exige aussi son propre droit.

L'export publie une destination privée neuve, avec budget client25pages,4MiB et60secondes depuis la préparation initiale ; la reprise ne renouvelle pas cette échéance. Une sortie incomplète reste explicite. Préserver son répertoire voisin `.preparing` après échec. `human resume-export` reprend avec les mêmes gateway, fichier de credential, contexte et destination finale, puis vérifie la sélection conservée. Après60secondes, un export incomplet ne peut plus reprendre même si son contexte300secondes reste valide. Budget expiré ou contexte refusé/expiré exigent une nouvelle autorisation et un export explicite vers une autre destination neuve, sans effacer la préparation non résolue.

## Dashboard et erreurs

Choisir l'accès local nominatif dans le formulaire de connexion, saisir seulement le credential personnel depuis votre lecteur privé, puis sélectionner un contexte proposé. La connexion viewer historique reste distincte. Changer d'identité, mode ou contexte retire données, curseurs et exports précédents. Ressources et événements temps réel passent par les mêmes autorisations Rust que le CLI ; le navigateur n'accède jamais au moteur.

| Résultat | Action |
|---|---|
|401, authentification refusée | La session humaine se ferme. Vérifier état du credential/compte puis se reconnecter explicitement. |
| Contexte expiré/révoqué | Retirer ses données et curseurs, relire l'identité puis choisir un contexte proposé. |
| Ressource introuvable/refusée | Vérifier les droits explicites. Un identifiant inaccessible ne révèle pas son existence chez autrui. |
|503 `migration_required` | Conserver la source et vérifier la correspondance du binaire, de la configuration et du format. La V1 s’installe sur une nouvelle source privée. |
|429 `audit_read_budget_exhausted`, `contact_operator` | Arrêter les retries automatiques et faire examiner le budget durable d'audit par l'opérateur. |
| Autre refus 429, capacité ou taille de page | Suivre l'action de retry/réduction indiquée, sans élargir les permissions. |
| Audit ou stockage indisponible | Les lectures exigeant un audit sont refusées. Réparer capacité/stockage avant reprise. |

Le client SSE reprend seulement après une trame complète validée. Un retry peut dupliquer des événements ; posséder un curseur ne prouve ni réception ni téléchargement. La révocation bloque les lectures futures, pas les octets déjà reçus. Identité locale, identité OIDC, identité de workload et authentification fournisseur IA restent indépendantes.

## Budgets d'audit et capacité des flux

Les commandes et chiffres propres aux anciens schémas ci-dessous conservent leur périmètre de validation d’origine.

Les lectures humaines d'identité, ressources, événements et exports exigent leur
propre reçu durable. Les lots SSE livrés aussi ; un poll SSE vide ne crée aucun
reçu. Ces budgets cumulatifs sont partagés par tous les credentials, contextes
et sessions du même principal canonique dans un tenant. Reconnexion, rotation du
credential et redémarrage du gateway ne rendent aucun crédit. Identités locale
et OIDC restent distinctes ; le produit ne déduit pas qu'elles désignent la même
personne.

Sans politique explicite, chaque capacité événements et octets de payload définit :

| Admission | Plafond ou réserve par défaut |
|---|---|
| Ensemble des reçus humains d'un tenant | Moitié de la capacité physique |
| Reçus humains d'un principal | Un huitième de la capacité physique |
| Réserve contrôle, protégée de l'ingestion ordinaire et des reçus humains/workload | Un quart de la capacité physique |
| Réserve maintenance d'identité, protégée des écritures ordinaires, contrôle, humaines et workload | Un huitième de la capacité physique |

Les réserves se soustraient à l'occupation totale réelle ; les événements
ordinaires déjà présents consomment toujours de la place. La maintenance
d'identité comprend révocations et autres modifications autorisées : cette
réserve est elle aussi finie. Les octets sont ceux du payload UTF-8 préparé
exactement persisté, pas ceux de la réponse ni du fichier SQLite. Le plafond
physique de payload est 256 Mio ; `--max-events` règle celui des événements.
Les capacités automatiques trop petites pour représenter les budgets protégés
désactivent explicitement les nouvelles lectures humaines, sans relever le
plafond physique ni invalider le stockage existant. Les lectures exigent aussi
un schéma5–10 validé ; les lectures brokers exigent7–10, les lectures workers exigent10 et partagent les mêmes budgets humains cumulatifs.

En schéma5–10, l'ingestion ordinaire s'arrête à la capacité physique diminuée
des deux réserves, en événements et en octets indépendamment. Les faits du
contrôle de confiance, décisions, mutations typées du contrôle et marqueurs
genesis hors ligne peuvent utiliser la part contrôle, en préservant la réserve
d'identité. La maintenance d'identité peut utiliser la capacité physique restante.
La route Rust authentifiée ou la méthode de contrôle typée choisit cette classe ;
`kind`, provenance et autres labels du payload ne permettent pas de la choisir.
La [route fermée des faits du contrôle](../../api.md#ingestion-et-faits-du-contrôle--ingestion-and-control-facts)
accepte les trois genres fixes d'audit D5 uniquement par livraison runner. Leurs
reçus descriptifs ne prouvent ni retrait ni autorisation d'exécution.

Ce changement d'admission utilise la politique et l'occupation durable existantes ;
il ne migre ni ne réinitialise la base. Un audit historique valide déjà au-dessus
du nouveau seuil ordinaire reste lisible et ses rejeux exacts restent idempotents ;
les nouvelles écritures ordinaires sont refusées. L'occupation existante peut
aussi ne laisser aucune part contrôle disponible. La préserver et examiner les
limites réelles, sans supprimer de traces ni changer de credentials. Le refus
`429 audit_write_budget_exhausted` avec `contact_operator` est cumulatif, sans
retry périodique.

[audit-capacity.json](examples/audit-capacity.json) donne les défauts résolus pour
`--max-events 100000`. Copier ce fichier dans le répertoire de contrôle privé
existant avec le mode0600. Pour le gateway local, ajouter
`--audit-capacity-file /absolute/private/ai-guard/audit-capacity.json` à sa
commande habituelle. Cette option est incompatible avec `--tenants-file` : avec
un registre, placer plutôt le même objet JSON dans le champ optionnel
`audit_capacity_policy` de chaque tenant concerné. Conserver les autres champs
et les chemins de données existants. Les commandes hors ligne `human provision`,
`resume-provision` et `apply` acceptent la même option de fichier. Employer la
même politique et le même `--max-events` voulus entre consommateurs ; le défaut
du plafond d'événements est `1000000` hors ligne et `100000` pour le gateway.
Changer la politique ne remet jamais l'usage enregistré à zéro. Le diagnostic
de démarrage indique politique résolue, provenance et empreinte, sans prouver
qu'il reste de la capacité disponible.

`429 audit_read_budget_exhausted` avec `retry_action:"contact_operator"` est un
refus cumulatif : ne pas relancer sur un timer. Conserver base, politique et
exports incomplets, puis faire examiner occupation et politique par l'opérateur.
Une augmentation explicite peut permettre des lectures seulement si capacité
physique et réserves le permettent. Aucune procédure d'archivage/purge qualifiée
n'est fournie ici ; supprimer des événements ou redémarrer ne constitue pas une
reprise. L'épuisement physique et l'indisponibilité du stockage obligatoire
restent503. Un profil voisin indisponible peut donner une réponse d'identité
partielle ; elle ne prouve pas que des droits ont disparu.

Le dashboard conserve ce 429 et l'action `contact_operator` lorsque son
précontrôle d'identité humaine rencontre ce refus, y compris lorsque la capacité
configurée désactive les lectures humaines. Il fournit un message local fixe,
sans en-tête `Retry-After`. Les pannes temporaires de transport et les erreurs de
précontrôle non reconnues restent 503 `identity_unavailable` avec `retry` ; elles
ne prouvent pas l'épuisement du budget durable.

L'admission SSE humaine permet quatre flux vivants par principal canonique et
24 flux humains par tenant, dans le total32 partagé existant. Huit places
restent disponibles aux flux techniques lorsque le pool humain est plein. Ces
bornes fixes sont distinctes des permis I/O Store et des budgets de reçus.
Fermer les flux inutiles avant de réessayer un refus de concurrence. Un Body
retenu garde ses permis jusqu'au drop, même après erreur terminale ou EOF
observé ; un client qui ne poll pas peut immobiliser sa part. Chaque poll
revérifie expiration et révocation. Ces bornes ne prouvent ni un plafond de tous
les sockets HTTP ni une éviction autonome.

## Activer les capacités des droits humains

**Historique.** La V1 installe directement les marqueurs natifs du format choisi. La migration ci-dessous a quitté le CLI V1.

Sept capacités sont protégées par un marqueur d’identité explicite : `read_memberships`, `read_configuration`, `approve_egress` et `settle_execution` (contextes d’administration), `launch_session`, `send_session_message` et `stop_session` (contextes personnels). Sur une base legacy, le marqueur admet aussi `approve_launch`, déjà accepté par les formats possédés 14 et 15. Tant que la base du tenant ne porte pas ce marqueur, un membership ou une préparation locale qui en contient une est refusé avec `migration_required` et rien n’est ajouté ; les nouvelles actions de lecture humaine (synthèse, appartenances, quota, usage, configuration et lectures du contrôle de session) sont refusées de la même façon. Le marqueur ne change pas le format de la base ; c’est un événement de la chaîne d’identité que les versions antérieures refusent de rejouer : elles ouvrent alors la base comme défaillante et refusent toute opération. Conservez donc la sauvegarde qu’il crée si un retour à une version précédente peut être nécessaire.

Le marqueur exige une base qui porte déjà le marqueur du registre workers (formats 10 à 13, après la migration explicite 9→10). Arrêtez d’abord le gateway et tous les brokers, puis exécutez :

```sh
"$AIGUARD_BIN" migrate-human-rights --data <tenant.sqlite> --tenant-id <tenant> \
  --backup <nouvelle-sauvegarde-privee.sqlite> --confirm-control-stopped --max-events <capacite>
```

La commande refuse de démarrer sans `--confirm-control-stopped`. Elle écrit une nouvelle sauvegarde vérifiée, ajoute le marqueur une seule fois et affiche un rapport JSON dont `from_version` et `to_version` valent tous deux le format inchangé. Une seconde exécution est refusée avec `the human rights marker is already installed` ; une base de format inférieur à 10 est refusée avec `requires the worker registry marker: store formats 10 to 13`.

Une version antérieure ne peut pas utiliser une base qui porte le marqueur : prévoyez une mise à jour, pas un retour arrière. Revenir à une version antérieure impose de restaurer la sauvegarde dans une nouvelle destination privée, ce qui **abandonne tous les événements d’audit enregistrés après le marqueur** ; la base restaurée refuse de nouveau les capacités protégées. Sur les bases des sources possédées (formats 14 et 15), ces capacités ne sont admises qu’en présence du marqueur vérifié : installez-le sur la base legacy avant son adoption dans le profil possédé, ou utilisez la maintenance journalisée possédée ci-dessous sur une base déjà adoptée. Les bases MySQL refusent le marqueur et les capacités protégées tant que le rejeu d’identité MySQL ne les prend pas en charge.

### Bases possédées déjà adoptées (formats 14 et 15)

**Historique.** L’adoption et son activation privée ont quitté le parcours V1.

`migrate-human-rights` refuse une base possédée. Pour un tenant déjà adopté par le [parcours des sources humaines](../human-sources-maintenance/README.fr.md), arrêtez le gateway, le dashboard, l’ingress et tous les brokers, puis installez chaque marqueur d’identité en attente à partir de l’activation publiée :

```sh
agentsandbox human-sources human-rights install \
  --human-sources-activation /absolute/control/human-preparation/activation.json \
  --tenant-id tenant-a \
  --maintenance-dir /absolute/control/human-rights-tenant-a \
  --confirm-control-stopped
```

Le répertoire de maintenance doit être nouveau, privé et situé hors du répertoire de préparation et de tout répertoire de source. La commande écrit le `plan.json` de la clôture active inchangée, prend les verrous propriétaires de toute l’union et publie `identity-markers-intent-v1`. Elle copie le Store14/15 choisi dans `backups/source.sqlite`, vérifie la copie par SQLite et publie `identity-markers-backup-v1` avant d’ajouter les marqueurs en attente dans une seule transaction. Après le commit, elle rouvre et rejoue la source puis publie `identity-markers-confirmed-v1` avec les reçus des marqueurs. Le format de la base, son ancre et l’activation du gateway restent valides. Le rapport JSON contient `state`, `backup_path`, les reçus des marqueurs et `readiness` à `not_checked`.

Les refus renvoient une ligne fermée `human_rights_step_refused; step=…; state=…`. Un échec de confirmation peut arriver après le commit de la transaction.

| `state` | Signification et action |
|---|---|
| (option absente) | Sans `--confirm-control-stopped`, la commande ne démarre pas et ne crée rien. |
| `human_rights_owner_busy` | Un gateway ou une autre maintenance détient les verrous propriétaires. Arrêtez-le, puis lancez `resume` sur le même répertoire. |
| `human_rights_already_installed` | Rien n’est en attente ; aucun enregistrement de journal ni sauvegarde n’a été écrit. Le nouveau répertoire ne contient que son plan ; vous pouvez le supprimer. |
| `human_rights_source_unknown` | Le tenant n’est pas une base de tenant de cette activation. |
| `human_rights_format_unsupported` | La source adoptée ne correspond pas au format et à l’ancre de l’activation (par exemple un Store15 encore publié comme Store14). |
| `human_rights_backup_inventory_limit` | L’inventaire de sauvegarde dépasse son plafond. Conservez le répertoire pour examen hors ligne. |
| `human_rights_backup_directory_invalid` | Le caractère privé du répertoire de sauvegarde ou d’une entrée n’a pas pu être vérifié. Conservez le répertoire et vérifiez le propriétaire, les permissions et l’identité du répertoire d’origine. |
| `human_rights_journal_conflict` | Le répertoire, son plan, son journal ou sa sauvegarde diffèrent de cette maintenance, ou le répertoire chevauche la préparation. Conservez tout et réconciliez ; rien n’est écrasé ni réparé. |

Après une interruption ou un acquittement perdu, conservez le répertoire et relancez `resume` avec les mêmes options lorsque ses contrôles peuvent réussir. La commande réutilise le plan et l’identifiant de migration enregistrés. Si une interruption précède la publication du reçu de sauvegarde, la reprise peut conserver la copie interrompue et publier le reçu d’une nouvelle copie vérifiée. Une fois publié, le reçu fixe le `backup_path` des reprises suivantes. Le résultat vaut `installed` quand cette invocation valide les marqueurs et `confirmed` quand elle rejoue un commit antérieur. La sauvegarde indiquée constitue le chemin de retour. La restaurer dans une nouvelle destination privée abandonne tous les événements enregistrés après le marqueur, comme indiqué ci-dessus. [Limites des sauvegardes et examen hors ligne](../human-sources-maintenance/README.fr.md#marqueurs-didentité-en-place-sur-les-bases-adoptées)

Le contrôle de confiance peut introduire ou réactiver chacune de ces capacités : `human apply` sans `actor` appelant, ou `human provision --capability read-memberships` (de même `read-configuration`, `launch-session`, `send-session-message`, `approve-launch`, `approve-egress`, `stop-session`) après le marqueur. Un administrateur d’organisation qui détient `manage_memberships` peut conserver ou retirer celles réservées au contrôle (`read_memberships`, `read_configuration`, `launch_session`, `send_session_message` et les deux lectures de registre), jamais les ajouter ni les réactiver ; `approve_egress` et `approve_launch` ne sont délégables, dans l’organisation, que par un administrateur dont l’appartenance active les détient, à un autre membre ou à lui-même ; un droit qu’il s’est retiré n’est pas réactivé par lui-même. `stop_session` n’est pas réservée au contrôle : un administrateur qui détient `manage_memberships` peut aussi l’ajouter, mais seulement si sa propre appartenance active détient `stop_session` (le plafond de délégation de toute capacité). L’arrêt d’une session native (`POST /api/v1/human/owned/sessions/{session_id}/stop`, [API](../../api.md#arrêt-humain-dune-session-native--human-stop-of-a-native-session)) la lit depuis un contexte personnel : l’initiateur d’une session l’arrête sans elle, et un détenteur n’arrête qu’une session dont le grant lui partage `metadata`, dans le même tenant et la même organisation. Une capacité seule n’ouvre aucune vue ni commande : le gateway revalide à chaque requête le membership, le plafond OIDC et chaque permission de ressource.

## Autoriser la lecture nominative du registre workers

**Historique.** Cet exemple s’applique aux anciens schémas et à leurs binaires correspondants.

La capacité administrative distincte `read_worker_registry` exige la migration explicite9→10 et l’accord du contrôle sur le membership. Suivre la [lecture nominative des workers](WORKERS.fr.md) pour la procédure locale/OIDC, les budgets d’audit partagés, la restauration, les limites des données et l’écart obligatoire d’attribution personnelle. Aucun droit brokers/ressources existant n’accorde ce droit.
