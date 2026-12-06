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

**Historique (retiré en V1).** Les anciennes commandes hors ligne `migrate-control`, `human provision`, `human resume-provision` et `human apply` ont été supprimées de la CLI V1. La V1 native démarre sur un stockage SQLite Store15 neuf via `agentsandbox human-sources initialize-native` (chemins hôte) ou `agentsandbox up --initialize-new` (volume Compose), comme décrit dans [SQLite V1 natif](#native-sqlite-v1) ci-dessus. Conserver toute base pré-V1 (schémas 1–14) archivée en lecture seule ; ne pas tenter de migration en place avec le binaire V1.

### Créer le compte et conserver sa reprise

**Historique (retiré en V1).** Les commandes hors ligne `human provision` et `human resume-provision` ont été supprimées de la CLI V1. En V1 native, créer l'administrateur local initial du tenant avec `agentsandbox human-sources initialize-native` (ou `agentsandbox up --initialize-new`), et ajouter des lecteurs de contenu locaux supplémentaires avec `agentsandbox human-sources provision-local-reader` (contrôle arrêté). Conserver le fichier credential de chaque utilisateur en `0600` sous un parent privé hors de tout workspace exécuté.

### Autoriser explicitement les ressources

**Historique (retiré en V1).** La commande hors ligne `human apply` a été supprimée de la CLI V1. En V1 native, le compte local initial créé par `initialize-native` / `up --initialize-new` détient les capacités d'administration du tenant (`manage_grants`, `manage_memberships`, etc.), et la gestion déléguée des partages (`manage_grants`) passe par les API humaines authentifiées V1 et l'éditeur **Ressources → Gérer les partages** du dashboard (soumis aux règles de délégation Rust côté serveur). Ne jamais éditer directement les projections SQLite.

### Autoriser la lecture nominative du registre brokers

**Historique (retiré en V1).** Les anciennes commandes `migrate-control` (5→6→7), `human provision --capabilities read-broker-registry` et `human apply` ont été supprimées de la CLI V1. Les installations natives V1 Store15/16 incluent le registre humain owned des brokers (`GET /api/v1/human/owned/brokers`) dès la création.

`read_broker_registry` est une capacité d'administration distincte sur les métadonnées d'infrastructure de tout le tenant authentifié. Elle n'expose ni contenus de ressources, ni grants brokers bruts, ni credentials, ni inventaire workers, ni export. `read_tenant_metadata` conserve son filtre d'organisation. Seule l'autorité de contrôle de confiance (initialisation native ou manifeste OIDC + plafond de claims vérifiés) peut introduire ou réactiver ce droit tenant-wide ; un administrateur d'organisation détenant `manage_memberships` peut le conserver ou le retirer sur une appartenance existante, jamais l'ajouter ni le réactiver. OIDC exige aussi le plafond explicite sur claims vérifiés décrit dans le [guide SSO](../sso/README.fr.md#activer-explicitement-la-lecture-du-registre-brokers).

Après réouverture des services de contrôle voulus, se connecter normalement et choisir un contexte **administration** actuellement proposé contenant `read_broker_registry`. Le dashboard propose **Brokers** et **Brokers enregistrés du tenant.** ; un contexte possédant cette seule capacité ouvre directement cette vue. Il ne lit automatiquement ni ressources, ni événements, ni export, ni leur flux SSE. Il n'existe ni `human brokers` ni commande brokers dans le CLI SSO au premier plan ; utiliser le dashboard ou le [contrat HTTP humain](../../api.md#registre-brokers-humain--human-broker-registry). Ne jamais saisir une clé runner dans le navigateur.

Le tableau et **Détails du broker** montrent heure d'évaluation serveur, incarnation courante, révisions d'autorisation/heartbeat, autorités déclarées, dernière réception, expirations et reçu durable. **Bail courant** signifie que le bail enregistré est courant ; cela ne prouve pas un worker en fonctionnement. **Heartbeat d’une ancienne incarnation** conserve la dernière déclaration reçue sans l'attribuer à la nouvelle incarnation. Une page vide réussie signifie aucune ligne enregistrée à cette position et heure d'évaluation, jamais une activité runtime nulle. Les lignes proviennent de vrais brokers enrôlés ([contrôle de fédération](../federation-control/README.fr.md)), sans événement synthétique ni édition manuelle de SQLite.

La pagination est live, avec au plus 100 lignes et 256 Kio par réponse ; le dashboard en demande 25. Les lignes peuvent changer entre pages, sans total ni snapshot. Conserver le curseur opaque exact, le contexte, la version d'autorisation et la limite. Le serveur borne une traversée à 1000 pages/16 Mio dans la durée absolue du contexte, au plus 300 secondes. Ce n'est pas un crédit d'audit renouvelable.

**Actualiser** relit la vue sélectionnée. L'actualisation automatique est déclenchée au plus toutes les 30 secondes lorsque Brokers est visible ; latence réseau, files d'attente, navigateur suspendu ou contrôle déconnecté peuvent prolonger l'attente. Ce n'est ni un délai de réponse ni une borne de retrait des droits. Un 403 retire lignes, détails et curseurs et propose **Relire mes accès**. Changer de contexte, quitter Brokers ou se déconnecter annule ses lectures et retire sa page ; les réponses tardives ne peuvent repeupler l'ancienne vue.

Chaque page, même vide, exige un reçu durable dans les budgets humains existants du tenant/principal. Autorisation, projection bornée et reçu sont engagés dans une transaction Store ; la route réauthentifie avant publication. Le reçu constate la lecture, sans prouver livraison, exécution ou checkpoint signé externe. Une panne d'audit ne rend aucune page. Un 429 `audit_read_budget_exhausted` avec `contact_operator` exige une intervention, pas des retries périodiques. Le dashboard conserve la dernière page datée/périmée et arrête les lectures automatiques, même après changement de visibilité ou resélection. Préserver base, politique et reçus, examiner occupation/réserves puis réparer la cause. Après intervention, **Relire après intervention de l’opérateur** permet une tentative explicite ; seul un succès courant permet de reprendre l'actualisation. Les pannes temporaires de capacité/transport restent distinctes. Ne jamais supprimer l'audit, renouveler les credentials ou réinitialiser le stockage pour récupérer de la capacité.

Cette vue ne qualifie ni transport multi-brokers, ni fédération, ni agrégation workers/sessions, ni complétude runtime, ni capacité 100, ni release production. Elle ne change aucun contrat de quota ou facturation : l'allocation reste non facturable et l'usage non observé reste inconnu. Consulter les preuves d'ingénierie pour la portée réelle de validation des sources correspondantes.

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
`--max-events 100000`. En V1 native (`--tenants-file`), placer l'objet JSON dans
le champ optionnel `audit_capacity_policy` de chaque entrée tenant concernée
(l'ancienne option mono-tenant `--audit-capacity-file` et les commandes hors
ligne `human provision`/`resume-provision`/`apply` ont été supprimées en V1).
Conserver les autres champs et les chemins de données existants. Employer la
même politique et le même `--max-events` voulus entre consommateurs. Changer la
politique ne remet jamais l'usage enregistré à zéro. Le diagnostic de démarrage
indique politique résolue, provenance et empreinte, sans prouver qu'il reste de
la capacité disponible.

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

**V1 native :** Les installations SQLite Store15 neuves créées avec `human-sources initialize-native`, `up --initialize-new` ou `setup prepare` portent automatiquement le marqueur d’identité `human_rights_v2` et le catalogue complet `session_prepare_v1` dès la création. Les anciennes commandes de maintenance `migrate-human-rights` et `human-sources human-rights install|resume` (ainsi que `--human-sources-activation`) ont été retirées et supprimées de la CLI V1.

Sept capacités relèvent du modèle des droits humains : `read_memberships`, `read_configuration`, `approve_egress` et `settle_execution` (contextes d’administration), ainsi que `launch_session`, `send_session_message` et `stop_session` (contextes personnels). Les bases MySQL possédées servent actuellement uniquement `ResourcesRead` et `EventsReadMetadata` et n’exposent pas ces opérations supplémentaires.

### Bases possédées déjà adoptées (formats 14 et 15)

**Retiré en V1.** L’adoption pré-V1 (`human-sources prepare|apply`) et la pose de marqueurs en place (`human-sources human-rights install|resume` avec `--human-sources-activation`) ont été supprimées en V1. Les installations V1 neuves démarrent directement sur Store15 avec tous les marqueurs présents.

Un administrateur d’organisation détenant `manage_memberships` peut conserver ou retirer les capacités réservées au contrôle (`read_memberships`, `read_configuration`, `launch_session`, `send_session_message`, `read_broker_registry`, `read_worker_registry`) via l’éditeur d’appartenances du dashboard, mais jamais les ajouter ni les réactiver ; `approve_egress`, `approve_launch` et `settle_execution` ne sont délégables dans l’organisation que par un administrateur dont l’appartenance active les détient (un droit retiré à soi-même n’est pas réactivé par soi-même). `stop_session` est délégable dans le même plafond ; l’arrêt d’une session native (`POST /api/v1/human/owned/sessions/{session_id}/stop`, [API](../../api.md#arrêt-humain-dune-session-native--human-stop-of-a-native-session)) la lit depuis un contexte personnel (l’initiateur d’une session l’arrête sans elle, et un détenteur n’arrête qu’une session dont le grant lui partage `metadata` dans le même tenant et la même organisation). Une capacité seule n’ouvre aucune vue ni commande : le gateway revalide à chaque requête le membership, le plafond OIDC et chaque permission de ressource.

## Autoriser la lecture nominative du registre workers

**Historique.** Cet exemple s’applique aux anciens schémas et à leurs binaires correspondants.

La capacité administrative distincte `read_worker_registry` exige la migration explicite9→10 et l’accord du contrôle sur le membership. Suivre la [lecture nominative des workers](WORKERS.fr.md) pour la procédure locale/OIDC, les budgets d’audit partagés, la restauration, les limites des données et l’écart obligatoire d’attribution personnelle. Aucun droit brokers/ressources existant n’accorde ce droit.
