# Plan de contrôle de fédération owned

[English](README.md) · [Index de configuration](../README.fr.md) · [Publisher de broker distant owned](../federation-broker/README.fr.md) · [Identités workload](../workloads/README.fr.md) · [Adopter les sources humaines](../human-sources-maintenance/README.fr.md)

> **Candidat d'intégration local, non activé et non qualifié.** Root a retenu
> la maintenance Rust IdentityAuthority hors ligne, le profil final fermé
> `broker_supervision_owned_v2` et le journal version 2. Feuilles Claude et
> coutures parentes sont composées ; C3 ajoute la reprise exacte après rotation
> avant première activation. Compilation, formatage, tests, QA, runtime,
> multi-hôte et fournisseurs : `NOT_RUN` sur ce candidat. Procédures ci-dessous
> avec emplacements fictifs. Root conserve revue, admission QA et activation.

## Périmètre

Le profil owned permet à un broker distant de publier sa présence déclarée
vers le plan de contrôle de son propre tenant, sous une identité émise par une
maintenance hors ligne et authentifiée dans la source retenue du tenant. Ce
guide couvre :

- le cycle de vie hors ligne de l'identité broker : `enroll`, `rotate`,
  `revoke`, `resume`, `status` (sous-commandes de
  `agentsandbox human-sources broker-identity`) ;
- le modèle de confiance de la remise d'enrôlement ;
- les sept routes fermées de supervision owned sur le transport de contrôle ;
- la réservation supervisée owned (`broker_reservation_owned_v1`, G05/E3) ;
- la page humaine des brokers owned sur `GET /api/v1/human/owned/brokers` et
  son candidat dashboard intégré en source (qualification HTTP et visuelle
  encore `NOT_RUN` sur cette composition) ;
- le diagnostic des refus fermés, la sauvegarde/restauration et la reprise.

Il ne couvre pas le publisher, qui a son propre
[guide](../federation-broker/README.fr.md). Rien dans ce profil n'admet un
worker, un relais, un runtime Kubernetes ou une sortie réseau, n'envoie de
commande distante, ne fence un processus, ne libère un quota ni ne mesure un
usage. Un heartbeat est une déclaration dont la réception est observée ; un
checkpoint est une liste `DeclaredPartial` d'au plus 100 têtes déclarées
(32 Kio, `has_more`). Une liste vide ne prouve jamais une activité nulle.

## Ce qui existe et ce qui n'existe pas

| Élément | État |
|---|---|
| Contrat final v2 et journal v2 | Source intégrée ; ancien profil refusé, aucune conversion v1 implicite |
| Routes Store/API, page humaine et cycle IdentityAuthority hors ligne | Source composée ; validation et activation en attente |
| Réconciliation exacte après rotation et Superseded append-only financé | Source candidate implémentée ; tests écrits NOT_RUN |
| Sélecteur humain de protocoles de lecture | Broker owned v1 disponible ; worker/fédération explicitement indisponibles, sans permission implicite |
| Intégration dashboard | Livraison frontend distincte ; aucune qualification navigateur déduite ici |
| Writer d'identité online, invalidation ciblée d'index | Non admis ; maintenance hors ligne seulement |
| Compilation, formatage, tests, runtime, qualification multi-hôte | NOT_RUN sur ce candidat |

## Prérequis

1. L'union des tenants est déjà adoptée avec la
   [maintenance des sources humaines](../human-sources-maintenance/README.fr.md) :
   chaque Store de tenant est au format **14 ou 15** et son descripteur retenu
   exige exactement ce format ; Auth5 si l'OIDC est sélectionné. Un Store au
   format 6–13 conserve les voies de présence legacy et est refusé ici
   (`migration_required`).
2. Les options explicites de sources owned utilisées par le gateway sont
   disponibles : `--human-sources-manifest`, `--tenants-file` et
   `--human-control-config-revision` (plus `--oidc-config` et
   `--human-oidc-mapping-revision` lorsque l'OIDC est activé).
3. **Tous** les consommateurs sont arrêtés : gateway, dashboard, ingress et
   brokers. `--confirm-control-stopped` est l'attestation de l'opérateur. La
   commande prend aussi les vrais verrous propriétaires : un gateway en marche
   la fait refuser avec `owned_union_owner_contended`. Un ancien processus
   n'est pas fencé.
4. Un répertoire parent privé (propriétaire seul, mode `0700`) existe pour le
   nouveau répertoire de plan, hors de tout répertoire de source, projet et
   export.

L'ouverture de l'union enregistre une incarnation de contrôle dans **toutes**
les sources, exactement comme un démarrage du gateway. Chaque sous-commande,
`status` compris, écrit donc cet enregistrement : aucune n'est un diagnostic
SQLite en lecture seule.

## Modèle de confiance et remise

La maintenance génère elle-même le bearer du broker (32 octets du générateur
du système, même format `aigw1_` que le CLI workload). Le bearer n'apparaît
jamais dans un argument, le plan, un reçu, la remise, la sortie standard ou
un journal. Seule son empreinte SHA-256 atteint le Store. Avant toute
écriture, l'empreinte est comparée à chaque credential technique
runner/viewer et à chaque credential humain et workload, courant ou
historique, de chaque source ; une collision refuse le plan.

Un `enroll` ou un `rotate` terminé laisse deux fichiers privés dans le
répertoire de plan :

| Fichier | Contenu |
|---|---|
| `bearer` | Le secret et un retour à la ligne, mode `0600`, créé exclusivement avant le plan. |
| `enrollment.json` | `OwnedBrokerEnrollmentV2` public : profil, origine canonique du gateway, révision de closure à l'émission, sujet engagé, autorité unique, lease, échéance du grant, échéance du credential, heure d'émission et reçus d'audit du grant et du binding. Ni bearer ni empreinte. |

La remise est construite uniquement depuis des reçus committés, puis
recoupée en authentifiant le nouveau bearer par le même chemin Store scopé
que le gateway. Elle **n'authentifie rien par elle-même** : à chaque
opération, le gateway authentifie le bearer dans la source retenue et compare
le sujet engagé. Après `enroll`, transférer les deux fichiers vers l'hôte du
broker par un canal privé et les garder en `0600` ; suivre le
[guide du publisher](../federation-broker/README.fr.md) (livré avec le lot
publisher) pour les installer avec de nouveaux journaux owned. Après
`rotate`, seul le nouveau `bearer` part vers l'hôte du broker ; voir
[Faire tourner le bearer](#faire-tourner-le-bearer). Le champ
`publisher_action` du rapport indique l'action exacte de chaque commande.

Le sujet engagé comprend : installation, ID de closure, source, format de
source, tenant, namespace de contrôle, broker, incarnation, credential,
révision de binding et révision de grant. La révision de closure est
seulement observée : elle peut avancer, mais une valeur inférieure à celle
déjà acquittée est une régression. Tout changement d'un champ épinglé exige
une nouvelle remise et un nouveau journal publisher.

## Compatibilité et migration

| Profil | Format du Store | Accès |
|---|---|---|
| Présence legacy | 6–13 heartbeat, 12–13 checkpoint | Routes legacy, inchangées |
| `broker_supervision_owned_v2` | Exactement 14 ou 15, égal au descripteur retenu | Routes owned scopées uniquement |

Aucun format n'est servi par les deux profils. Une migration 14→15 change un
pin et exige un nouvel enrôlement. Un gateway qui ne sert pas le profil owned
refuse les routes owned : par `/control`, `404 unknown_control_route` avec
`outcome:not_dispatched` ; par le routeur public sans le marqueur du gate,
`503 identity_unavailable`. Un ancien binaire ne connaît pas la
sous-commande `broker-identity` ; conserver le binaire qui a créé un plan pour
le reprendre.

## Prendre la preuve de sauvegarde

Tous les consommateurs étant arrêtés, prendre une copie cohérente du Store du
tenant sélectionné avec la procédure de sauvegarde SQLite existante, par
exemple `sqlite3 <store-du-tenant> ".backup '<nouveau-fichier-de-sauvegarde>'"`
(à valider dans votre environnement). Ensuite :

- la garder comme fichier régulier à lien unique, en mode `0600`, dans un
  répertoire privé qui n'est le répertoire **d'aucune** source, et hors des
  fichiers de configuration de l'union ;
- vérifier qu'aucun fichier `-wal`, `-journal` ou `-shm` ne se trouve à côté ;
- relever son SHA-256 (`shasum -a 256 <nouveau-fichier-de-sauvegarde>` ou
  `sha256sum <nouveau-fichier-de-sauvegarde>`).

Avant la première mutation, la commande vérifie le fichier et son empreinte
(avant et après), l'ouvre en lecture seule et immuable, et contrôle format,
schéma, liaison et quota du tenant, namespace de contrôle, intégrité de la
chaîne et `quick_check`. Sa tête d'audit doit être **exactement** l'état de la
source avant l'enregistrement d'incarnation de cette session. Une sauvegarde
prise avant un autre démarrage du gateway ou une autre session de maintenance
est donc refusée : en prendre une nouvelle. Une reprise exige le même fichier
et la même empreinte, et sa tête doit rester un préfixe de la chaîne vivante.

## Enrôler un broker

```sh
agentsandbox human-sources broker-identity enroll \
  --human-sources-manifest /chemin/absolu/prive/ai-guard/closure/manifest.json \
  --tenants-file /chemin/absolu/prive/ai-guard/tenants.json \
  --human-control-config-revision <revision> \
  --confirm-control-stopped \
  --backup-file /chemin/absolu/prive/sauvegardes/<tenant>-avant-enrolement.sqlite \
  --backup-sha256 <64-hex-minuscules> \
  --tenant-id <tenant-id> \
  --new-broker \
  --authority-id 00000000-0000-4000-8000-000000000001 \
  --runtime-kind docker \
  --lease-seconds <1-300> \
  --grant-not-after <heure-RFC3339> \
  --gateway-origin https://<hote-controle> \
  --plan-dir /chemin/absolu/prive/identite-broker/<nouveau-plan>
```

- Passer les options explicites exactes de sources owned utilisées par le
  gateway : `--human-sources-manifest`, `--tenants-file` et
  `--human-control-config-revision`, plus éventuellement `--oidc-config` avec
  `--human-oidc-mapping-revision` lorsque l'OIDC est sélectionné, et
  `--max-events` lorsqu'une borne d'événements personnalisée est configurée.
- Utiliser `--broker-id <uuid-broker>` au lieu de `--new-broker` pour un
  broker existant ou un ID choisi par l'opérateur. Si ce broker a encore un
  grant actif, ajouter `--replace-active-grant` : un nouveau grant utilise
  toujours une nouvelle incarnation.
- `--authority-id` est un libellé court (`A-Z a-z 0-9 . _ : -`, au plus
  128 octets) ; `--runtime-kind` vaut `docker` ou `podman`. C'est un périmètre
  déclaré, pas un adaptateur installé ; aucun broker Kubernetes n'est admis
  par ce profil. Un broker qui servira un [profil d'exécution owned](../broker/README.fr.md#configurer-un-profil-dexécution-owned)
  exige un UUID en minuscules, avec tirets et non nul (par exemple la sortie
  de `uuidgen | tr A-Z a-z`), du type de runtime du profil : ce broker l'emploie
  comme autorité runtime de chaque lancement et refuse tout autre libellé.
- Le grant expire au plus 366 jours plus tard. `--credential-expires-at` est
  facultatif, jamais après le grant, et vaut le grant par défaut. Les heures
  sont conservées en UTC à la milliseconde.
- `--gateway-origin` est l'origine canonique qu'utilisera le broker : HTTPS,
  ou HTTP uniquement vers une IP littérale de loopback, sans utilisateur,
  chemin, query ni fragment.

Le répertoire de plan est neuf et n'est jamais adopté s'il existe. Il reçoit,
dans l'ordre, `bearer`, `plan.json` (tous les IDs d'opération fixés à
l'avance, les pins de source et la preuve de sauvegarde), un reçu
`step-<n>.json` par étape committée, puis `enrollment.json`. Étapes : un grant
avec une incarnation et un ID de credential neufs, puis un binding broker par
empreinte seule. Chaque étape s'exécute sous un epoch d'écriture neuf dans une
transaction `IdentityAuthority`. En cas de succès, la sortie standard est un
rapport JSON avec `state:"complete"`, l'engagement d'enrôlement, le sujet
public et `candidate_index:"rebuilt_at_next_gateway_start"`.

Redémarrer ensuite normalement le gateway : il reconstruit l'index des
candidats de l'union. Un gateway en marche devrait de toute façon le
reconstruire, car un changement de binding committé fait avancer la
génération de découverte owned.

## Faire tourner le bearer

```sh
agentsandbox human-sources broker-identity rotate \
  --human-sources-manifest /chemin/absolu/prive/ai-guard/closure/manifest.json \
  --tenants-file /chemin/absolu/prive/ai-guard/tenants.json \
  --human-control-config-revision <revision> \
  --confirm-control-stopped \
  --backup-file /chemin/absolu/prive/sauvegardes/<tenant>-avant-rotation.sqlite \
  --backup-sha256 <64-hex-minuscules> \
  --tenant-id <tenant-id> \
  --broker-id <uuid-broker> \
  --gateway-origin https://<hote-controle> \
  --plan-dir /chemin/absolu/prive/identite-broker/<nouveau-plan>
```

La rotation conserve credential, broker, incarnation et grant ; elle lie une
nouvelle empreinte de bearer et fait avancer la révision de binding. Le grant
doit être courant et le binding courant non révoqué et non expiré ;
l'échéance n'est jamais prolongée sur place (un grant ultérieur est un nouvel
enrôlement). L'ancien bearer cesse d'authentifier.

Sur le publisher, **remplacer seulement le fichier bearer, publisher arrêté**,
et conserver le fichier d'enrôlement d'origine et les deux journaux owned :
les pins de cet enrôlement admettent une révision de binding supérieure pour
les nouvelles opérations. Le `enrollment.json` écrit par `rotate` sert
uniquement de preuve des reçus de rotation et ne doit **pas** être installé
sur le publisher : son nouveau reçu de binding change l'engagement
d'enrôlement, donc les journaux existants seraient refusés comme étrangers, et
de nouveaux journaux vides refuseraient les têtes existantes du contrôle pour
la même incarnation (une tête distante n'est jamais adoptée). Le rapport
indique `publisher_action: replace_only_the_bearer_file_while_stopped_keep_enrollment_and_journals`.

Le rapport ne liste que `bearer` dans `files` et `enrollment.json` dans
`evidence_files`.

Ordre (parcours à valider par Root) : (1) arrêter le publisher owned pendant
que le gateway sert encore, afin qu'un Pending retenu puisse encore être
acquitté ; (2) vérifier en lecture seule que, dans chaque journal owned, le
dernier répertoire `op-*` contenant un `pending.json` contient aussi un
`ack.json` (un répertoire `op-*` final vide n'est pas un Pending) ; sinon un
Pending est retenu : redémarrer le publisher, gateway toujours en service,
jusqu'à son acquittement, l'arrêter de nouveau, ou le conserver et accepter le
cas bloqué ci-dessous ; (3) arrêter le gateway ;
(4) lancer `rotate` ; (5) remplacer le fichier bearer ; (6) démarrer le
gateway, puis le publisher. Un Pending conservé n'est jamais rejoué avec une identité/hash nouveaux.
La reprise v2 ci-dessous garde enrollment/journaux d'origine, puis enregistre
l'ACK historique exact ou supplante durablement une opération exactement
absente après barrière hors ligne. Conflit/unknown restent bloqués.

## Révoquer

```sh
agentsandbox human-sources broker-identity revoke \
  --human-sources-manifest /chemin/absolu/prive/ai-guard/closure/manifest.json \
  --tenants-file /chemin/absolu/prive/ai-guard/tenants.json \
  --human-control-config-revision <revision> \
  --confirm-control-stopped \
  --backup-file /chemin/absolu/prive/sauvegardes/<tenant>-avant-revocation.sqlite \
  --backup-sha256 <64-hex-minuscules> \
  --tenant-id <tenant-id> \
  --broker-id <uuid-broker> \
  --scope all \
  --plan-dir /chemin/absolu/prive/identite-broker/<nouveau-plan>
```

`--scope all` (défaut) révoque le grant, puis chaque binding non révoqué de
son incarnation courante ; `grant` ou `binding` ne révoque qu'un côté. Le
Store lie chaque révocation de binding au broker du plan : une étape de plan
qui désigne un credential d'un autre broker (ou d'un worker) est refusée avec
`broker_identity_durable_conflict` et ne révoque rien.
L'historique et les empreintes sont conservés : une empreinte révoquée reste
une collision et n'est jamais réémise. Après le démarrage suivant du gateway,
l'opération suivante du publisher est refusée (`owned_broker_forbidden` ou
`owned_broker_authentication_required`). La révocation ne prouve pas que les
workers se sont arrêtés et n'envoie aucune commande ; suivre les procédures
d'arrêt du broker et de réconciliation runtime. Juste après la validation de
la révocation du grant, les workers réservés jamais démarrés du broker sont
soldés et leur quota libéré ([réservation supervisée
owned](#réservation-supervisée-owned-côté-contrôle)). Le rapport d'un plan
qui révoque le grant nomme le résultat dans `revoked_reservations` :
`{"state":"settled","count":<n>}`, ou `{"state":"held","code":"<code owned>"}`
si ce solde a échoué ; la révocation reste validée et le démarrage suivant
du gateway solde ces workers. `resume` rejoue la révocation et les solde de
nouveau. Les workers qui peuvent détenir un objet runtime restent retenus.

## Reprendre une maintenance partielle

```sh
agentsandbox human-sources broker-identity resume \
  --human-sources-manifest /chemin/absolu/prive/ai-guard/closure/manifest.json \
  --tenants-file /chemin/absolu/prive/ai-guard/tenants.json \
  --human-control-config-revision <revision> \
  --confirm-control-stopped \
  --plan-dir /chemin/absolu/prive/identite-broker/<plan-existant>
```

La reprise exige des pins de source égaux (installation, ID de closure,
source, tenant, format, namespace) et une révision de closure sans
régression, le même fichier de sauvegarde et la même empreinte, et une tête de
sauvegarde qui reste un préfixe de la chaîne vivante. Elle rejoue ensuite
chaque étape dans l'ordre avec son ID d'opération fixé :

- une étape committée renvoie son reçu original (`replayed`), comparé au reçu
  enregistré ;
- une étape dont le reçu a été perdu après commit est récupérée par ce même
  rejeu ;
- un contenu divergent pour la même opération est un conflit ;
- un reçu enregistré qui n'est plus dans la chaîne durable (par exemple après
  restauration d'une sauvegarde contrôle plus ancienne) arrête **avant**
  toute écriture.

Un `enrollment.json` existant est vérifié contre les reçus et jamais
réécrit. Un refus indique `state=partial_maintenance` avec `completed_steps`
et `total_steps` lorsque cette exécution a confirmé au moins une étape.
Conserver le répertoire de plan ; ne jamais le modifier, le renommer ni le
réutiliser. Si une étape ne peut plus s'appliquer (par exemple le grant a
expiré avant son binding), révoquer puis créer un nouveau plan.

## Lire l'état et l'historique

```sh
agentsandbox human-sources broker-identity status \
  --human-sources-manifest /chemin/absolu/prive/ai-guard/closure/manifest.json \
  --tenants-file /chemin/absolu/prive/ai-guard/tenants.json \
  --human-control-config-revision <revision> \
  --confirm-control-stopped \
  --tenant-id <tenant-id> \
  --broker-id <uuid-broker> \
  --history-limit 20
```

Le rapport montre `evaluated_at`, la vue du broker (révision de grant, état
`unseen|current|stale|expired|revoked|clock_uncertain`, lease, échéance,
`runtime_inventory_complete:false`), les bindings de l'incarnation courante et
une page d'historique d'un credential, du plus récent au plus ancien, sans
empreinte (`--credential-id`, par défaut celui du grant ;
`--before-revision` pour la page suivante).
`broker_presence:"absent_from_complete_durable_read"` est une absence durable
complète dans ce Store de tenant. Une page d'historique porte
`count_scope:"page"` ; une page vide ne prouve pas l'absence d'historique.

## Routes de supervision owned (côté contrôle)

Après admission des coutures par Root, le transport de contrôle classe
exactement ces cibles à la racine du gateway (après retrait de `/control`) :

| Opération | Méthode et chemin | Corps | Réponse |
|---|---|---|---|
| identité | `GET /api/v1/owned/brokers/identity` | aucun | ≤ 4 Kio |
| vue de soi | `GET /api/v1/owned/brokers/self` | aucun | ≤ 16 Kio |
| heartbeat | `POST /api/v1/owned/brokers/heartbeats` | ≤ 4 Kio | ≤ 16 Kio |
| checkpoint | `POST /api/v1/owned/brokers/checkpoints` | ≤ 36 Kio | ≤ 40 Kio |
| vue de soi checkpoint | `GET /api/v1/owned/brokers/checkpoints/self` | aucun | ≤ 40 Kio |
| réconciliation heartbeat (lecture) | `POST /api/v1/owned/brokers/heartbeats/reconcile` | ≤ 96 Kio | ≤ 128 Kio |
| réconciliation checkpoint (lecture) | `POST /api/v1/owned/brokers/checkpoints/reconcile` | ≤ 96 Kio | ≤ 128 Kio |
| protocole de session Kubernetes | `GET /api/v1/owned/brokers/kubernetes/session-reservation-protocol` | aucun | ≤ 128 Kio |
| réservation de session Kubernetes | `POST /api/v1/owned/brokers/kubernetes/session-reservations` | ≤ 64 Kio | ≤ 128 Kio |
| observation de session Kubernetes | `GET /api/v1/owned/brokers/kubernetes/session-reservations/{id}` | aucun | ≤ 128 Kio |
| confirmation de session Kubernetes (lecture) | `POST …/session-reservations/{id}/confirmations` | ≤ 64 Kio | ≤ 128 Kio |
| réclamation / état d'effet Kubernetes | `POST` / `GET …/session-reservations/{id}/effects` | ≤ 64 Kio / aucun | ≤ 128 Kio |
| résultat d'effet Kubernetes | `POST …/session-reservations/{id}/effect-results` | ≤ 64 Kio | ≤ 128 Kio |
| terminal de Pod Kubernetes | `POST …/session-reservations/{id}/terminals` | ≤ 64 Kio | ≤ 128 Kio |
| règlement Kubernetes | `POST …/session-reservations/{id}/settlements` | ≤ 64 Kio | ≤ 128 Kio |

Les lignes Kubernetes (port G11, `…` = `/api/v1/owned/brokers/kubernetes`)
utilisent la capacité des sessions broker, un UUID de réservation canonique
non nul et les corps de requête et de réponse R2. Leurs refus de session
gardent l'enveloppe R2 `session_lifecycle_*` ; les refus de preuve, de source
et de transport utilisent l'enveloppe owned. L'abandon et la reprise par un
successeur ne sont pas encore des routes owned.

La réconciliation authentifie le binding courant actif avant le lookup global
d'operation_id, dans la même transaction de source que l'historique exact
r→r+1, la tête et les reçus. Le reçu réel d'incarnation du propriétaire courant,
strictement après rotation, prouve la barrière de réouverture exclusive. Un
autre broker/type/hash sous cet ID est un conflit, jamais une absence. Lecture
incomplète, indisponible, masquée ou périmée ne devient jamais NonCommitted.

CommittedExact conserve identité d'opération r et reçu séparés de
l'observation r+1, sans write métier ni POST. NonCommitted exige absence
globale exacte et prédécesseur local exact ; alors seulement le publisher
finance et synchronise Superseded append-only avec un remplacement/UUID
complet unique, mêmes séquence/CAS et snapshot checkpoint. Guard et rejeu
ordinaires restent exacts. Aucune migration de journal v1, adoption distante,
exception de credential révoqué ou nouvelle autorité d'exécution. Voir le
[contrat de reprise publisher](../federation-broker/README.fr.md#reprise-exacte-après-rotation).

Octets exacts uniquement : ni décodage, ni query, ni alias HEAD, ni préfixe.
Le gate résout le bearer dans l'index complet des candidats construit au
démarrage (exactement un candidat workload désigne la seule source qui peut
l'authentifier ; aucun SQL sur un autre tenant) et l'authentifie dans une
transaction contrôlée de cette source, puis prend le permis de présence du
tenant et attache un marqueur privé ; un handler sans ce marqueur répond
`503 identity_unavailable` avant tout corps, Store ou audit.

Chaque opération s'exécute ensuite dans **une seule** transaction contrôlée
de la même source : la génération de découverte relevée au démarrage est
comparée à la génération courante, le même bearer est authentifié à nouveau
et doit rester la preuve broker du gate, l'identité engagée est reconstruite,
le sujet et les engagements de la requête sont comparés, le hash d'entrée
privé du registre est recalculé contre le miroir commun avant tout rejeu ou
mutation, et la génération est comparée de nouveau avant le commit. Une
génération changée (par exemple un binding modifié depuis le démarrage)
refuse avec `owned_source_rebuild_required` **sans** mutation et ferme les
contextes humains jusqu'au redémarrage du gateway. Une réponse positive n'est
publiée qu'après commit et écran de masquage, jamais altérée ; un refus
après un commit possible est `owned_response_withheld`. Les opérations de
présence partagent les quatre permis de présence du tenant, et la voie de
lecture Store du gateway avec les lectures humaines ; leur latence sous la
recette à trois workers n'est pas mesurée (`NOT_RUN`).

## Routes d'exécution owned (côté contrôle)

La chaîne de session native emploie un profil fermé distinct,
`broker_execution_owned_v1` (décision de coordination du 29 novembre 2026).
Ses 15 membres figurent ci-dessous ; la boîte des STOP a été ajoutée par la
décision du 29 novembre 2026, avant toute publication du profil. Le profil de
présence garde ses sept opérations ; une fois le profil publié, une nouvelle
opération d'exécution exige une nouvelle version de ce profil, jamais une
extension de celui de présence. Le même binding broker owned authentifie les deux profils ;
un credential humain, worker, runner, viewer ou autre credential technique
n'authentifie jamais ici.

| Membre | Méthode et chemin à la racine du gateway | Corps | Réponse |
|---|---|---|---|
| boîte des lancements (lecture) | `POST /api/v1/owned/brokers/launch-inbox` | ≤ 1 Kio | ≤ 64 Kio |
| boîte des STOP (lecture) | `POST /api/v1/owned/brokers/stop-inbox` | ≤ 1 Kio | ≤ 64 Kio |
| matériel du lancement | `GET /api/v1/owned/brokers/launches/{launch_operation_id}` | aucun | ≤ 512 Kio |
| décision initiale | `POST /api/v1/owned/brokers/launches/{launch_operation_id}/decision` | ≤ 1 Kio | ≤ 64 Kio |
| réservation supervisée | `POST /api/v1/owned/brokers/supervised-reservations` | ≤ 256 Kio | ≤ 512 Kio |
| transition du worker | `POST /api/v1/owned/brokers/workers/{worker_id}/transitions` | ≤ 256 Kio | ≤ 512 Kio |
| Arm | `POST /api/v1/owned/brokers/workers/{worker_id}/arms` | ≤ 256 Kio | ≤ 512 Kio |
| lecture d'un Arm | `GET /api/v1/owned/brokers/workers/{worker_id}/arms/{arm_id}` | aucun | ≤ 512 Kio |
| claim de démarrage armé | `POST /api/v1/owned/brokers/workers/{worker_id}/armed-start-claims` | ≤ 64 Kio | ≤ 512 Kio |
| claim de démarrage d'un helper | `POST /api/v1/owned/brokers/workers/{worker_id}/helper-start-claims` | ≤ 64 Kio | ≤ 64 Kio |
| observation d'un helper | `POST /api/v1/owned/brokers/workers/{worker_id}/helper-observations` | ≤ 64 Kio | ≤ 16 Kio |
| nettoyage d'un helper | `POST /api/v1/owned/brokers/workers/{worker_id}/helper-cleanup` | ≤ 64 Kio | ≤ 16 Kio |
| demande d'export | `POST /api/v1/owned/brokers/workers/{worker_id}/export-requests` | ≤ 64 Kio | ≤ 16 Kio |
| événements d'exécution | `POST /api/v1/owned/brokers/workers/{worker_id}/events` | ≤ 256 Kio | ≤ 16 Kio |
| activité du fournisseur | `POST /api/v1/owned/brokers/workers/{worker_id}/provider-activity` | ≤ 256 Kio | ≤ 16 Kio |

Les identifiants sont des UUID non nuls en minuscules avec tirets, comparés
octet par octet. Aucune query, aucun alias HEAD, aucune barre finale ni
correspondance par préfixe ; une autre graphie donne
`404 unknown_control_route` et une autre méthode
`405 control_method_not_allowed`, toutes deux avant l'authentification. Les
membres dont la requête typée n'est pas encore raccordée gardent les maxima du
transport ; chaque membre fixe sa propre borne à son raccordement.

Le gate authentifie le bearer exactement comme pour la présence, prend l'un des
huit permis **d'exécution** du tenant (distincts des quatre permis de
présence), attache un marqueur privé et le travail retenu, puis lit le corps
borné. Un handler sans eux répond `503 identity_unavailable` avant tout corps,
Store ou audit. Les refus emploient l'enveloppe fermée d'exécution
`{"error":{"code","message","retry_action","profile":"broker_execution_owned_v1"}}` :

| Code | HTTP | Action de reprise |
|---|---|---|
| `owned_execution_authentication_required` | 401 | `contact_operator` |
| `owned_execution_forbidden` (credential humain, technique ou de worker, binding révoqué ou hors périmètre, ou concession courante sans autorité du runtime du gabarit de lancement) | 403 | `contact_operator` |
| `owned_execution_invalid_request`, `owned_execution_protocol_mismatch` | 400 | `contact_operator` |
| `owned_execution_not_found` (y compris la ressource d'un autre tenant) | 404 | `contact_operator` |
| `owned_execution_identity_mismatch`, `owned_execution_operation_conflict`, `owned_execution_state_conflict`, `owned_execution_launch_closed`, `owned_execution_clock_uncertain` | 409 | `contact_operator` |
| `owned_execution_format_not_admitted` | 503 | `contact_operator` |
| `owned_execution_supervision_inactive`, `owned_execution_source_rebuild_required`, `owned_execution_operation_not_available`, `owned_execution_audit_unavailable`, `owned_execution_response_unpublishable`, `owned_execution_credential_ambiguous` | 503 | `wait_for_operator` |
| `owned_execution_unavailable` | 503 | `retry_same_operation` |
| `owned_execution_response_withheld` | 503 | `reconcile_same_operation` |

**État actuel :** les routes, bornes, gate et codes existent. Quatre des 15
membres sont raccordés au Store : la boîte des lancements et le matériau de
lancement, qui ne servent que les lancements ouverts désignés pour le broker
authentifié ; la boîte des STOP (`POST /api/v1/owned/brokers/stop-inbox`, au
plus 32 par page), qui ne sert que les STOP humains des lancements qui lui sont
désignés ; et l'activité fournisseur, qui n'enregistre un lot que pour une
tentative dont l'autorité d'exécution appartient à la concession courante du
broker. Avant le Store, ce membre refuse avec `owned_execution_invalid_request`
un lot invalide pour le worker de la route ou qui contient le bearer du broker
ou un secret du gateway, puis prend une place par événement dans le budget
d'ingestion du tenant (200 par seconde, partagé avec toute autre ingestion), et
refuse avec `owned_execution_unavailable` quand il est épuisé. Les 11 autres
répondent `503 owned_execution_operation_not_available` à un broker admis. Rien
n'est réservé, démarré, arrêté, réglé ou exporté par ce profil avant que la
tranche de chaque membre n'arrive avec ses tests. Les refus du gate, le binding
admis, les trois lectures raccordées et les refus de l'activité fournisseur sont
couverts par des tests hors ligne sur un gateway préparé nativement. Un lot
enregistré exige un worker admis sous la concession du broker, qu'aucun chemin
natif ne crée avant la réservation owned de worker ; il est `NOT_RUN`, comme la
recette à trois workers et l'exécution runtime.

## Réservation supervisée owned (côté contrôle)

Décisions du mainteneur du 29 novembre 2026 (G05/E3 en mode owned). La
cible est un membre de l'ensemble fermé des opérations d'exécution owned
`broker_execution_owned_v1`, `POST /api/v1/owned/brokers/supervised-reservations`
(route, gate et permis d'exécution figurent ci-dessus ; le handler répond
actuellement `503 owned_execution_operation_not_available` jusqu'à son
raccordement aux corps Store ci-dessous, vérifiés au niveau Store seulement).

La requête porte le sujet attendu par le broker (installation, clôture,
tenant, namespace, source, format, broker, incarnation, credential, révision
de grant) et le `SupervisedAdmissionV1` exact. Son reçu de décision est la
décision initiale durable du lancement ; la réservation n'appelle aucun
évaluateur externe. Un broker ne peut pas revendiquer une approbation
humaine. Dans une transaction contrôlée de la source, qui authentifie de
nouveau le même bearer et reconstruit le sujet engagé :

1. un autre sujet (incarnation, tenant, grant) est refusé, tête et quota
   inchangés ;
2. une opération existante n'est rejouée que pour le même hash de requête et
   rend le **même reçu** (séquence et empreinte) ; un autre contenu sous la
   même opération est un conflit ;
3. une opération neuve exige l'autorité d'exécution vivante (`lease.active`),
   un grant courant dont l'autorité est exactement celle du lancement avec
   son runtime (Docker ou Podman), un grant nominatif de Session actif et un
   initiateur qui reste un compte actif détenant `LaunchSession` ;
4. le reçu de décision durable est vérifié, la politique déterministe et le
   quota du tenant sont appliqués, puis la réservation et son attribution
   sont inscrites dans un seul événement.

L'événement est un enregistrement de supervision de version 3. Il lie
tenant, namespace, source, broker et incarnation à l'opération, au worker, à
la tentative, à l'autorité runtime et au reçu de décision, avec les
révisions vérifiées du binding, du grant et du grant de Session et le hash
de la requête. Un refus de politique ou de quota est un reçu durable
attribué, sans worker.

Chaque étape suivante d'un worker owned est présentée par l'incarnation de
broker de son attribution, authentifiée de nouveau dans la transaction de
l'étape : un autre broker ou une autre incarnation du tenant est refusé
(`Forbidden`) et un worker d'un autre rail est un conflit d'état. Prepare et
CreateIssued exigent l'autorité d'exécution vivante et une attribution encore
courante ; `Created` après un CreateIssued durable est une observation et
n'exige ni l'une ni l'autre. Le premier claim de démarrage revalide
l'attribution : un grant révoqué ou expiré, un binding révoqué, un grant de
Session clos ou un initiateur sans `LaunchSession` la ferme comme un
conflit. Un grant nomme une seule incarnation : un binding renouvelé
(rotation) de cette incarnation reste admis, et un grant ultérieur est une
nouvelle incarnation, qui ne reprend jamais le worker. Sans preuve de broker,
un claim scopé sur les formats 14 et 15 ne réclame aucun worker.

Un worker dont le démarrage n'a jamais été réclamé (réservé, en préparation,
incertain ou créé, quota retenu) peut être soldé par cette incarnation de
broker, y compris après un redémarrage et sans grant qui le couvre encore :
son quota est libéré vers `cancelled` et rien n'est créé. Le solde inscrit
son présentateur et la preuve déclarée (`absent`, ou `removed` après une
création durable) avec sa provenance (`declared` ou `observed`) ; le plan de
contrôle ne vérifie pas cette preuve. Un rejeu exact rend le même reçu et un
autre contenu sous la même opération est un conflit ; un worker réclamé ou
déjà soldé est refusé. L'activation native d'un démarrage ultérieur trouve
alors le Store au repos.

Ces contrôles et la recherche d'une exécution par le `start_operation_id`
de son claim sont vérifiés au niveau Store seulement ; leurs routes
appartiennent à l'ensemble d'exécution et restent `NOT_RUN` en HTTP.

Pas encore disponible : le producteur de la décision initiale
(`security.decision`), la liaison au matériel du lancement et à son gabarit,
les sources Store16 et les sources MySQL owned 14/15, que ce lot
n'implémente pas. Une source SQLite 14 est refusée (`FormatNotAdmitted`) :
SQLite 14 sort du produit.

Un grant renouvelé est une nouvelle incarnation, qui ne reprend jamais un
worker ; seuls une révocation ou un solde par un opérateur libèrent les
workers de l'incarnation précédente. Juste après la validation de la
révocation d'un broker, ses workers réservés jamais réclamés sont soldés,
chacun dans sa propre transaction : ils n'ont aucun objet runtime, donc la
révocation (son opération et son événement) les déclare `absent`. Seul un
worker dont l'état durable prouve qu'aucun démarrage n'a été émis est soldé
ainsi : réservé (jamais en démarrage émis ni incertain), quota retenu, sans
CreateIssued, sans claim de démarrage, sans armement d'exécution, sans claim
de helper et sans étape d'effet Kubernetes. Un échec de ce solde ne bloque ni
n'annule jamais la révocation ; il est signalé par un diagnostic (le
[rapport de `revoke`](#révoquer) le nomme), et le démarrage suivant solde ces
workers avant l'activation native, sans action d'un opérateur. Sans rien à
solder, cette étape du démarrage n'écrit rien.

Les workers du broker qui peuvent détenir un objet runtime (en préparation,
incertains, créés) restent retenus jusqu'au solde par un opérateur
nominatif. Ce solde par un opérateur existe seulement comme corps Store : sa
route est en attente et il reste `NOT_RUN` en HTTP. Il exige la capacité de
tenant `settle_execution`, règlement d'exécution ([guide
SSO](../sso/README.fr.md#configurer-les-permissions-effectives)) : un compte
local actif dont l'appartenance active au tenant la détient, revérifiée dans
la transaction du solde ; un opérateur OIDC est refusé tant que le lot
identité ne sait pas revérifier sa session admise. Il ne s'applique qu'une
fois que l'incarnation du worker ne peut plus se présenter (son broker est
révoqué ou un grant ultérieur nomme une autre incarnation) ; avant, le broker
solde lui-même ses workers. Il admet un worker dont le démarrage n'a jamais
été réclamé : réservé (avec la preuve `absent`), en préparation (y compris
après CreateIssued), incertain ou créé. Il inscrit l'opérateur et la preuve
énoncée comme `declared` ; `removed` exige un CreateIssued durable, et un
worker dont le démarrage existe est refusé. Le plan de contrôle ne vérifie
pas cette preuve.

Tant que le lot identité ne sait pas revérifier
que la session OIDC d'un initiateur reste admise, sous le plafond
enregistré au lancement, une session dont le propriétaire est une identité
OIDC est refusée : la réservation répond `LaunchClosed` et le premier claim
un conflit. Seuls les initiateurs locaux sont admis. L'autorité d'exécution vient de
l'activation native après quiescence prouvée (G11). La qualification sur
moteur réel est `NOT_RUN`.

## Page humaine des brokers owned

Sur un gateway owned, `GET /api/v1/human/owned/brokers` (query `limit` de 1
à 100, 25 par défaut, et `cursor` scellé) sert la page owned. Sa forme n'est
pas celle de la page legacy du registre : elle a donc son propre chemin et
porte `profile:"human_broker_registry_owned_v1"` ; le chemin legacy
`GET /api/v1/human/brokers` y reste fermé (`503 identity_unavailable`), comme
avant. Cette composition intègre le parseur et les états owned du dashboard
ainsi que son chemin proxy GET exact. Le dashboard choisit cette page depuis
l'annonce explicite `read_profiles` du gateway, indépendamment des permissions.
La qualification HTTP et visuelle intégrée reste `NOT_RUN` sur cette source ;
ces changements n'activent pas le profil et n'apportent pas de vues owned
workers/fédération. Un gateway legacy refuse le chemin owned avant toute
authentification ou travail Store.

La page utilise une preuve humaine locale dans un contexte Administration
avec la capacité `ReadBrokerRegistry`, revalidé dans la transaction de
lecture de la source propre de la preuve. L'audit de lecture obligatoire est
ajouté avant toute page, même vide ; un échec d'audit ne renvoie aucune page.
La page porte `count_scope:"page"`, jamais un total du tenant ; les
fraîcheurs heartbeat et checkpoint sont indépendantes ; `clock_uncertain` est
explicite. Les IDs de job, hashes, IDs d'opération et de credential et
libellés d'autorité ressemblant à un chemin sont exclus. Le curseur est
scellé pour ce profil owned et n'ouvre jamais une page legacy.

`checkpoint.status` vaut `received`, `absent` ou `unknown`, d'après deux
lectures d'index bornées : d'abord les 128 opérations de registre les plus
récentes du broker ; si elles ne contiennent aucune publication et que des
opérations plus anciennes existent, les 4096 publications de checkpoint les
plus récentes du tenant (lues au plus une fois par page). `absent` n'est
indiqué que depuis un historique complet : toutes les opérations du broker,
ou toutes les publications du tenant. `unknown` signifie qu'aucune des deux
bornes ne contient de publication de ce broker et qu'un historique plus
ancien existe, par exemple pour un broker qui ne publie que des heartbeats,
dans un tenant de plus de 4096 publications de checkpoint ; il n'est jamais
présenté comme absent. La vue `checkpoints/self` du broker lit sa dernière
publication sans cette borne.

## Diagnostiquer les refus fermés

Les refus de maintenance sont une ligne sur la sortie d'erreur :
`broker_identity_refused; reason=<code>; state=<état>; completed_steps=<n>; total_steps=<m>; action=<action>; command=<commande>`.

| Motif | Signification | Action |
|---|---|---|
| `owned_union_owner_contended` | Un gateway détient encore les verrous propriétaires. | L'arrêter, puis réessayer. |
| `owned_union_open_refused`, `owned_union_activation_refused`, `owned_union_tenants_refused` | L'union, l'activation ou le registre ne s'est pas ouvert comme pour le gateway. | Vérifier options et fichiers ; les conserver. |
| `owned_union_selection_required`, `owned_union_options_incomplete`, `control_stop_attestation_required`, `broker_selection_required` | Il manque exactement une voie d'union, ses options complètes, l'attestation d'arrêt ou exactement l'un de `--broker-id`/`--new-broker`. | Corriger les arguments. |
| `broker_identity_invalid_input` | Un argument est invalide (heure, lease, origine, autorité, ID). | Le corriger ; aucune étape de plan n'a été écrite. |
| `broker_identity_union_mismatch` | Tenant absent, pins de source changés ou closure en régression. | Vérifier la configuration de l'union et la closure. |
| `broker_identity_migration_required` | Le Store du tenant n'est pas au format 14/15. | Migrer d'abord hors ligne. |
| `broker_identity_backup_refused` | Sauvegarde absente, altérée, en alias, avec fichier compagnon, ou pas exactement l'état d'avant la session. | Prendre une nouvelle sauvegarde, contrôle arrêté. |
| `broker_identity_plan_conflict` | Répertoire existant, fichier divergent, reçu non durable, entrée étrangère. | Conserver le répertoire ; réconcilier avec `status`. |
| `broker_identity_plan_incomplete` | Fichier de plan absent (par exemple un bearer sans plan). | Aucune de ses opérations n'a été écrite ; créer un nouveau plan. |
| `broker_identity_plan_busy` | Un autre processus de maintenance détient le plan. | Attendre sa fin. |
| `broker_identity_state_refused` | L'état durable n'admet pas l'action (grant actif sans `--replace-active-grant`, rien à révoquer, binding révoqué…). | Consulter `status`. |
| `broker_identity_credential_collision` | L'empreinte générée existe déjà. | Créer un nouveau plan ; signaler la collision. |
| `broker_identity_durable_conflict` | Conflit de révision, de séquence ou de contenu dans le Store. | Consulter `status` ; ne reprendre que le même plan. |
| `broker_identity_clock_uncertain` | L'horloge du contrôle précède le plancher durable. | Réconcilier l'horloge, puis reprendre. |
| `broker_identity_audit_unavailable` | La capacité ou l'intégrité de l'audit a refusé l'écriture. | La rétablir, puis reprendre. |
| `broker_identity_unavailable` | Temporaire : source occupée, epoch, stockage. | Reprendre avec le même plan. |
| `broker_identity_handoff_refused` | Le nouveau bearer n'authentifie pas comme prévu. | N'installer aucune remise ; consulter `status` ; reprendre. |
| `broker_identity_output_refused`, `broker_identity_output_unavailable` | Le rapport n'a pas pu être encodé, filtré ou écrit. | Le résultat durable est inchangé ; lancer `status` ou `resume`. |

`state=no_step_confirmed_by_this_run` signifie que cette exécution n'a
confirmé aucune étape du plan (l'ouverture de l'union a tout de même
enregistré son incarnation) ; `state=partial_maintenance` signifie qu'au
moins une étape est durable et que le plan doit être repris, jamais
abandonné.

Les refus des routes owned utilisent l'enveloppe fermée
`{"error":{"code","message","retry_action","profile"}}` :

| Code | HTTP | Classe de reprise du publisher |
|---|---|---|
| `owned_broker_authentication_required` | 401 | arrêt |
| `owned_broker_forbidden` (y compris un credential de worker) | 403 | arrêt |
| `owned_invalid_request`, `owned_protocol_mismatch` | 400 | arrêt |
| `owned_identity_mismatch`, `owned_operation_conflict`, `owned_sequence_conflict`, `owned_clock_uncertain` | 409 | arrêt |
| `owned_migration_required` | 503 | arrêt |
| `owned_source_rebuild_required`, `owned_audit_unavailable` | 503 | attente opérateur |
| `owned_response_unpublishable`, `owned_credential_ambiguous` | 503 | attente opérateur |
| `owned_supervision_unavailable` | 503 | même opération après backoff borné |
| `owned_response_withheld` | 503 | réconciliation de la même opération |

Un credential de worker présenté sur une route de présence ou d'exécution est
refusé comme interdit : les contrôles de workload lèvent un refus de relais,
qui garde sa classe fermée (test unitaire). Les cas au niveau des routes sont
`NOT_RUN` tant que la réservation owned de worker ne peut pas délivrer un
credential de worker en natif.

`owned_source_rebuild_required` signifie que l'index ou la source retenue a
changé depuis le démarrage : redémarrer le gateway. `owned_credential_ambiguous`
signifie que l'empreinte présentée est revendiquée par plusieurs classes de
credential ou plusieurs sources. Les empreintes historiques sont conservées
pour toujours (une empreinte révoquée reste une collision), donc ce bearer ne
pourra plus jamais s'authentifier, même après révocation et redémarrage :
traiter le secret dupliqué comme compromis, donner au broker un nouveau bearer
(`rotate`) ou un nouvel enrôlement, et rechercher l'origine du doublon (par
exemple un Store copié ou restauré).
`owned_response_unpublishable` est un refus déterministe de publier une réponse
positive (collision de redaction ou invariant serveur). L'écran du Store
s'exécute avant le commit et annule la transaction ; l'écran du gateway
s'exécute après le travail Store et peut refuser une opération déjà durable.
Dans les deux cas, un nouvel essai ne peut rien changer : le publisher
conserve son Pending et, une fois la configuration du contrôle corrigée, le
rejeu exact renvoie le reçu d'origine. Un refus de présence legacy ou un corps
nommé inconnu n'est pas un code owned.

## Reprise après réception durable et réponse perdue

Un heartbeat ou un checkpoint est committé avec son événement d'audit et sa
projection dans une seule transaction. Si la réponse est ensuite perdue
(connexion coupée, délai dépassé, `owned_response_withheld`), le publisher
réessaie la **même** opération : le rejeu exact renvoie le reçu original avec
`replayed:true`, après revalidation de l'identité sous l'autorité courante.
La vue de soi heartbeat porte le reçu de la dernière opération heartbeat, lu
dans la même transaction que l'identité, pour qu'un publisher ne reconnaisse
que son opération exacte committée. Un contenu divergent avec le même ID
d'opération est `owned_operation_conflict` ; une identité révoquée, expirée ou
remplacée refuse même un rejeu exact.

Côté maintenance, une réponse perdue après une étape committée est récupérée
par `resume` : la même opération renvoie son reçu original.

## Sauvegarde et restauration

- Conserver la sauvegarde d'avant maintenance et son empreinte au moins
  jusqu'à la fin du plan et au redémarrage du gateway ; `resume` les exige.
- Conserver les répertoires de plan : ils contiennent le bearer de la dernière
  remise et les reçus committés. Les protéger comme des credentials.
- Restaurer une sauvegarde contrôle plus ancienne peut faire disparaître des
  étapes d'identité committées. Un `resume` ultérieur d'un plan dont les reçus
  ne sont plus durables s'arrête avant toute écriture ; réconcilier avec
  `status`. La restauration elle-même n'est pas une procédure qualifiée : elle
  peut faire revivre un grant ou un binding révoqué. Préférer la révocation
  puis un nouvel enrôlement à une restauration.
- Un journal ou une remise broker restaurés n'adoptent jamais une tête
  distante ; suivre le guide du publisher.

## Coutures Root non admises

| Patch | Fichier | Rôle |
|---|---|---|
| P00 | `src/broker_registry.rs` | Déclarer le module du contrat commun. |
| A01–A06 | `src/audit/…`, `src/audit.rs` | Déclarer les feuilles Store owned ; extraire les corps partagés du registre et des bindings ; visibilité et réexports. |
| A10–A15 | `src/api/…`, `src/control_transport.rs` | Candidats indexés par source, classement des routes, branche et marqueur du gate, routeur, route de la page humaine owned. |
| A20–A22 | `src/human_authority/maintenance.rs`, `src/human_authority.rs`, `src/human_sources_cli.rs` | Déclarer la maintenance, la rendre atteignable par le binaire, ajouter la sous-commande. |
| A23 | `docs/setup/README*.md` | Entrée d'index de ce guide. |

Ces coutures sont admises ensemble, en une seule intégration : appliquées en
partie, elles laissent des entrées inutilisées ou cassent des tests
existants. Les tests que Root adapte et exécute, les décisions D1/D2 et
l'ordre d'activation relèvent de l'intégration, pas de ce guide.

L'identité humaine annonce `read_profiles` sur le gateway owned : `broker_registry="human_broker_registry_owned_v1"` et `worker_registry="human_worker_registry_owned_v1"` sur SQLite natif Store15 et Store16 (le format 14 et l'ancienne clé `federation_registry` ont été retirés en V1). Le contrôle revalide `read_broker_registry` pour Brokers et `read_worker_registry` pour Workers dans le contexte d’administration proposé. La fédération physique multi-brokers reste hors périmètre V1. [Supervision](../supervision/README.fr.md)

## Qualification

Les sources SQLite natives V1 Store15 et Store16 (avec `source16_egress_limits` configuré) sont servies par le gateway owned ; le format 14 est retiré. Le transport multi-hôtes de brokers distants, la bascule physique et la qualification cluster Kubernetes restent ouverts hors périmètre V1 — consulter [CURRENT_STATE.md](../../engineering/CURRENT_STATE.md), [VALIDATION.md](../../engineering/VALIDATION.md) et [PRODUCTION_READINESS.md](../../engineering/PRODUCTION_READINESS.md) pour les preuves datées. Ce guide ne ferme aucun gate de production.
Contrat sémantique/versionné explicite et qualifications logicielles/runtime
sont requis ; aucun widening numérique ni qualification production globale
ne découle de l'implémentation 14/15 actuelle.
