# G06 — recette d’installation initiale MySQL owned

Critères d’acceptation tirés de `d2e3a277` pour une base dédiée fournie
par l’opérateur. L’installation sélectionne directement le format 14 ou 15.
[Plan G06](../../../docs/engineering/IMPLEMENTATION_PLAN.md#stockage-sql-configurable)

## Garde et publication

1. Ouvrir une connexion TLS dédiée sur la base configurée. Vérifier l’UUID
   serveur et le nom canonique de la base, prendre le verrou de cette cible,
   puis inventorier tables, vues, routines, événements et triggers avec une
   visibilité démontrée. Garder cette connexion pour le premier DDL, la
   transaction de publication et la vérification finale. Un reçu de prévol
   obtenu sur une connexion fermée ne donne aucun droit d’écrire.
2. Sur une cible non vide, vérifier dans un seul instantané en lecture seule
   le format demandé, le manifeste, la cible physique, le tenant, le namespace,
   l’ancre de l’opération exacte et la tête du préfixe initial. Les trois
   marqueurs de genèse doivent correspondre au journal et les autres
   projections doivent rester vides. Une cible Legacy, étrangère,
   divergente, partielle ou déjà passée au-delà de l’état initial est refusée
   sans DDL ni transaction d’écriture. Un verrou perdu ou un inventaire
   incertain ferme la préparation.
3. Sur une cible vide, exécuter les créations strictes prévues par le format.
   Factoriser les déclarations réellement communes avec le DDL Legacy. La
   sentinelle d’audit reste absente pendant le DDL. L’ancien lecteur doit
   refuser à chaque étape visible. Un arrêt après un DDL peut laisser des
   objets. La prochaine tentative les reconnaît comme un partiel et exige
   l’intervention de l’opérateur.
4. Vérifier le catalogue exact et la capacité à tenir les écritures durables.
   Dans une seule transaction InnoDB, poser les genèses et projections
   obligatoires, puis vérifier leur cohérence avec l’origine, la tête calculée
   et le verrou SQL. Publier la sentinelle 14 ou 15 avec cette même
   transaction. Avant le commit elle reste invisible aux autres connexions.
5. Après commit, relire sur la connexion verrouillée, dans un nouvel instantané.
   Confirmer le manifeste du format, le lien serveur/base/tenant/namespace,
   la genèse, les marqueurs obligatoires, la chaîne et les projections
   vérifiées et la tête durable. Le reçu de succès exige
   cette relecture et une libération certaine du verrou. Après une réponse
   perdue, refaire la vérification intégrale sous verrou en lecture seule.
   Une préparation incomplète ou incertaine reste fermée.

Le verrou arbitre les clients ai-guard qui l’utilisent. La recette exige
une cible réservée, sans administration concurrente du schéma ni autre
écrivain pendant la préparation.

## Compte opérateur du prévol

Réserver un compte TLS à l’opérateur chargé du prévol et de la future
préparation. Pour établir la visibilité du catalogue, le prévol exige les
droits directs `SELECT`, `SHOW VIEW`, `ALTER ROUTINE`, `EVENT`, `TRIGGER` et
`CREATE` à la portée globale. Il refuse toute révocation affichée et exige
l’absence de rôle actif si `partial_revokes` est activé. Les droits restent
stables pendant le contrôle. Le gateway et les autres comptes runtime
gardent leurs droits bornés au tenant.

Pour la publication et la recette History des formats 14 et 15, le
compte opérateur de recette reçoit aussi `INSERT`, `UPDATE` et
`REFERENCES` sur son seul schéma jetable. La recette vérifie ce grant
sur le nom littéral du schéma, y compris les underscores, et vérifie
la portée globale des droits d’inventaire. Le code MySQL 1142 indique
un refus de privilège et la recette conserve le résultat en échec.
[Preuve physique](../../../docs/engineering/VALIDATION.md#29-novembre-2026--validation-de-la-référence-review-dans-mysql-history)

Le CLI examine les deux registres avant de lire un fichier d’authentification.
Chaque registre associe une cible déclarée à un seul tenant. Le compte
opérateur est réservé à la préparation sur l’hôte et le port configurés.
L’opérateur vérifie les alias et l’identité du serveur dans le déploiement.

`SHOW GRANTS FOR CURRENT_USER()` décrit le compte courant. La sélection
effective des droits de schéma peut dépendre d’une autre entrée hôte pour le
même nom d’utilisateur. Un grant de schéma exact ou une attestation
d’unicité laisse donc la visibilité non prouvée. Un compte limité au schéma
reçoit `CatalogVisibilityUnconfirmed` avant l’inventaire. [Sélection des droits MySQL](https://dev.mysql.com/doc/refman/8.4/en/request-access.html) · [SHOW GRANTS MySQL](https://dev.mysql.com/doc/refman/8.4/en/show-grants.html)

## Sous-manifeste d’audit et publication restante

Le [sous-manifeste d’audit](../../../src/mysql_storage/owned_origin/preparation/audit_manifest.rs)
compose le [DDL d’audit partagé](../../../schema/mysql/audit-v1.sql), le
[DDL des reçus de décision](../../../schema/mysql/decisions-v1.sql) et le
[DDL MySQL des projections de revue](../../../schema/mysql/review-owned-v1.sql)
avant les [réservations worker](../../../schema/mysql/workers-v1.sql), puis
l’observation et l’allocation du [cycle de vie worker](../../../schema/mysql/worker-lifecycle-v1.sql).
Les tables de [supervision](../../../schema/mysql/supervision-v1.sql) et de
[supervision worker](../../../schema/mysql/worker-supervision-v1.sql)
suivent dans cet ordre. Le manifeste ajoute les mêmes DDL d’[identité](../../../schema/mysql/identity-v1.sql),
de [workload](../../../schema/mysql/workload-v1.sql) et de [registre broker](../../../schema/mysql/broker-registry-v1.sql)
aux deux formats. Les cinq [projections egress](../../../schema/mysql/egress-owned-v1.sql)
sont créées en dernier au format 15.
La connexion verrouillée vérifie les 30 tables InnoDB du format 14 ou les
35 du format 15, avec leurs colonnes, index et contraintes. Une table egress
en 14 ou une table egress manquante en 15 entraîne un refus. Le contrôle
compare l’expression qui réserve l’unicité aux bindings actifs et les
clés étrangères, y compris les colonnes ordonnées des liens composites.
Le reçu de décision est unique pour une demande et sa phase. Son lien
vers la chaîne d’audit et les deux contraintes de validation sont vérifiés.
Les tables worker, tentative et mutation ont leurs index et références
attendus. La colonne de rattachement de la mutation porte son index
explicite pour obtenir le même catalogue lors d’une installation neuve.
Deux index non uniques couvrent les liens de l’observation vers la tentative
et le worker. Un troisième couvre le lien de l’allocation vers le worker.
L’allocation est unique par tentative et par observation terminale, et son
snapshot conserve le contrat d’allocation non facturable.
Les deux projections de supervision restent vides. Les index primaires
et uniques déclarés couvrent leurs trois clés étrangères.
Toutes les tables doivent être vides avant la publication.
Une reprise refuse un catalogue incomplet ou une cible sans singleton publié. Le compte opérateur doit
pouvoir référencer les tables de la cible et garder `foreign_key_checks` et
`unique_checks` actifs dans la session d’installation.

- **Formats 14 et 15.** Le DDL MySQL reprend les colonnes des projections
  [`review_authority_meta`](../../../src/audit/review_authority.rs) et
  [`runner_review_bindings`](../../../src/audit/review_binding.rs). Une
  colonne générée nulle pour les bindings révoqués porte les deux index
  uniques des bindings actifs. Un tenant MySQL owned n’a pas de runner :
  History, comme l’ouverture du Store, exige que `runner_review_bindings`
  reste vide et refuse un marqueur de binding Review. Le rejeu complet
  de l’autorité Review requiert une incarnation associée à l’ancre de
  création MySQL. Le lecteur SQLite valide une ancre de conversion 13→14.
- **Format 15.** Le DDL reprend les clés tenant/session, les références à
  l’audit et la réservation fixe d’un événement et de 98 304 octets. La clé
  réservation → tête est immédiate sur MySQL. Le futur écrivain devra
  comptabiliser la réservation prévue dans la transaction avant l’append,
  puis écrire la révision et la tête avant la ligne de réservation. La genèse,
  le rejeu durable et la validation de cette séquence restent à livrer.
  [Schéma SQLite 15](../../../src/audit/egress/schema.rs) ·
  [Ordre des écritures SQLite](../../../src/audit/egress/mutation.rs)
- **Publication commune.** Le préparateur sélectionne explicitement le format
  14 ou 15. Le lecteur Legacy exige toujours le format 1. Le gateway ouvre
  un tenant MySQL owned ; ses routes humaines et techniques restent fermées.
  Les preuves du propriétaire d’exécution,
  de son epoch et des droits d’écriture limités au tenant restent ouvertes.
  [Lecteur MySQL](../../../src/mysql_storage/audit.rs) · [Fixture Legacy](GATEWAY_FIXTURE.md)

## Raccord de l’ancre neuve avant publication

Le préparateur vérifie l’opération exacte avec les UUID d’installation,
de source et de serveur, le tenant, le namespace, le format et le schéma
canonique issus de la configuration de confiance. Il vérifie de nouveau
l’absence de lignes dans la transaction InnoDB sur la connexion verrouillée.
[Ancre MySQL](../../../src/mysql_storage/owned_origin/fresh_anchor.rs) ·
[Publication](../../../src/mysql_storage/owned_origin/preparation/publication.rs)

| Séquence | Événement | Projection à la publication |
|---|---|---|
| 1 | `control.mysql.audit.genesis` | Lie le tenant et le namespace |
| 2 | `control.mysql.owned.source_anchor` | Lie la demande et la cible exactes |
| 3 | `control.identity.genesis` | `ai_guard_identity_meta`, révision d’autorisation 0 |
| 4 | `control.workload.genesis` | `ai_guard_workload_meta` |
| 5 | `control.broker_registry.genesis` | `ai_guard_broker_registry_meta` |

Le singleton est écrit en dernier avec la tête en séquence 5. La publication
rejoue la chaîne et les projections, puis revérifie la session et le verrou
avant le commit. Une nouvelle lecture sur cette connexion verrouillée compare
le catalogue et le même préfixe avant la remise du reçu. Après une réponse
incertaine, `--verify-only` avec les mêmes paramètres lit cet état sans
relancer la préparation. Un état partiel ou divergent reste fermé.

Les tables Review, supervision et egress restent vides à l’état initial.
Leurs preuves d’activation, l’admission nominative par le gateway et la
restauration restent ouvertes. Les recettes physiques de ce catalogue
étendu restent `NOT_RUN`.
[Recettes physiques](#recettes-physiques)

## Vérification en lecture seule d’une chaîne existante

`prepare-mysql-owned --verify-chain` vérifie une cible owned existante sans
exécuter le chemin de préparation fraîche. Utiliser les mêmes registres,
tenant, format et UUID que pour l’ancre attendue, puis ajouter cette option à
la commande habituelle :

```sh
agentsandbox prepare-mysql-owned \
  --registry "${QA_MYSQL_OPERATOR_REGISTRY:?}" \
  --gateway-registry "${QA_MYSQL_GATEWAY_REGISTRY:?}" --tenant "${QA_MYSQL_TENANT:?}" \
  --schema-version 15 --server-uuid "${QA_MYSQL_SERVER_UUID:?}" \
  --operation-id "${QA_MYSQL_OPERATION_ID:?}" \
  --installation-id "${QA_MYSQL_INSTALLATION_ID:?}" \
  --source-id "${QA_MYSQL_SOURCE_ID:?}" --verify-chain
```

Cette lecture seule compare le manifeste owned, l’ancre exacte et la chaîne
d’audit dans un même instantané. La table d’autorité Review peut être vide.
Si elle contient une ligne, le contrôle exige que sa source, sa séquence et son
hash correspondent à l’ancre de création, en séquence 2. La séquence et
l’empreinte d’incarnation peuvent être toutes deux absentes. Si elles sont
renseignées, l’empreinte doit correspondre exactement à celle de l’événement
à cette séquence dans la chaîne vérifiée.

History rapproche les projections worker et les reçus de décision du
journal avant de rejouer les projections identité, workload et registre broker.
Toutes ces lectures utilisent la même transaction. Chaque comparaison
d’identité, de workload et de registre lit au plus une ligne de plus que le
rejeu en attend, afin de détecter une ligne surnuméraire.

History refuse un marqueur de binding Review runner, un événement d’autorité
Review autre qu’une incarnation et un événement egress
(`UnsupportedOwnedProjection`). Il exige que `runner_review_bindings` et, au
format 15, les cinq tables `egress_policy_*` soient vides, comme l’ouverture
du Store. L’authentification d’un credential et l’époque du propriétaire
demandent leurs propres preuves.

Risque résiduel de la preuve de visibilité. À chaque ouverture, le Store lit
`SHOW GRANTS FOR CURRENT_USER()` sur la session qui détient le verrou de la
source, refuse un rôle actif et compare les droits au profil exact. Ce
contrôle vaut pour l’instant de l’ouverture : un droit accordé ensuite au
compte d’exécution (par exemple `DELETE` ou un DDL), un trigger, un event ou
une routine créés ensuite ne sont vus qu’à l’ouverture suivante. Une
modification en place d’une ligne ancienne du journal ou d’une projection
par une autre session disposant de droits DML n’est pas vue par le Store
ouvert : sa vérification après l’ouverture ne relit que ses propres ajouts,
et l’ouverture suivante la refuse. Une copie plus ancienne restaurée sur le
même UUID de serveur n’est pas détectée : la V1 ne conserve aucun témoin de
tête vérifiée hors de la base. Réserver le compte d’exécution au gateway,
restreindre son hôte et auditer le DDL du schéma lorsque le déploiement MySQL
le permet.

Coordonner les opérations d’administration du schéma avec le verrou de la
cible. Pour les objets créés sous d’autres noms
hors de cette coordination, le contrôle porte sur l’inventaire observé.
Le reçu `verification_mode: owned_audit_chain` atteste ces vérifications.
L’admission d’écriture du gateway conserve ses propres contrôles.
`--verify-chain` et `--verify-only` sont exclusifs.
Sans option, la commande conserve le mode de préparation fraîche.
La vérification a un budget de huit secondes. Si le délai expire, aucun reçu
n’est produit et la libération du verrou côté MySQL reste non confirmée.
Vérifier l’état de la session avant de reprendre l’administration du schéma.
La recette physique du catalogue 30/35 et du rejeu worker reste `NOT_RUN`.
Les résultats antérieurs s’appliquent au catalogue 12/17 de leurs gels.
Sur `981a2eac` du 28 novembre, l’opération Rust et le processus CLI passent sur MySQL
8.4.13 avec 14/TLS et 15/mTLS pour le contrôle de la séquence. Une connexion
témoin vérifie la tête, la projection Review et la libération du verrou
après les appels. Le libtest sur `10f995df` vérifie aussi le refus d’une
empreinte d’incarnation divergente. La recette physique du rejeu des bindings
reste à exécuter.
[Validation physique History](../../../docs/engineering/VALIDATION.md#vérification-physique-de-lhistorique-mysql)

## Recettes physiques

- **Libtest `e992a5a1` du 26 novembre (12/17 tables).** Le sélecteur
  `owned_fresh_source_publishes_once_and_refuses_reentry` passe en TLS puis
  en mTLS sur MySQL 8.4.13 ARM64. Il exerce les formats 14 et 15, le refus à
  la réentrée sur une cible non vide et le refus au niveau du Store Legacy.
  [Validation du libtest](../../../docs/engineering/VALIDATION.md#27-novembre-2026--publication-unique-mysql-owned-14-et-15)
- **CLI `38b64857` du 27 novembre (12/17 tables).** `prepare-mysql-owned` passe sur MySQL 8.4.13 sous
  Docker Desktop ARM64, format 14 avec mot de passe et TLS et format 15 avec
  mot de passe et mTLS. Chaque publication sur cible neuve atteint la
  séquence 2. La réinvocation exacte restitue les mêmes octets de reçu et
  préserve le DDL, les événements, la tête, l’inventaire et les projections.
  Les refus d’UUID serveur, de cible de registre divergente et de schéma
  étranger non vide laissent les états contrôlés intacts. La fermeture des
  ressources jetables est vérifiée.
  Binaire SHA-256 `65262cf18615bc14e563d2043f8b0d10fc32c33449f2ac515b911749c935bdb1`.
  Reçu privé SHA-256 `5f9b01012902f8f3fe452dd7ef7c1f6a67f3d07e270487127acb0a5e67f40d4c`.

La recette CLI couvre ces deux combinaisons. Une interruption pendant le DDL,
un rejeu divergent sur la base déjà publiée et le démarrage d’un ancien
binaire gateway sur ces cibles restent `NOT_RUN` pour ce CLI. L’admission
par le gateway owned, l’epoch du propriétaire, la restauration et les
parcours SQL-04 à SQL-06 restent ouverts. Le transfert d’un historique reste
une opération de l’opérateur lors d’un changement de stockage.
[Contrat de stockage](../../../docs/engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant)

## Témoins à exécuter sur cibles jetables

- Le test pur `owned_preparation_requires_the_locked_physical_target`
  vérifie que le manifeste reste lié à l’UUID serveur, au schéma canonique
  et à la session qui détient le verrou.
- Les tests purs `owned_audit_manifest_rejects_column_and_index_drift` et
  `owned_audit_manifest_requires_the_exact_enforced_checks` couvrent le refus
  d’une forme divergente. `owned_review_manifest_rejects_changed_binding_and_audit_links`
  vérifie le refus d’une expression générée ou d’une cible de clé étrangère
  divergente. `owned_review_ddl_preserves_active_uniqueness_and_audit_references`
  vérifie les clauses du DDL de revue. Les tests purs
  `owned_egress_ddl_is_selected_only_for_format_15` et
  `owned_egress_manifest_rejects_wrong_format_and_composite_edges` couvrent
  la sélection du bloc et le refus d’un catalogue ou d’un lien composite
  divergent. L’oracle ignoré
  `owned_audit_tables_remain_unpublished_and_refuse_reentry` exerce le
  sous-manifeste SQL sur des cibles séparées, puis le refus de reprise et le
  refus Legacy. Pour cet oracle, ajouter le privilège `LOCK TABLES` au
  compte opérateur QA sur son seul schéma jetable, au nom littéral (underscores
  échappés). Ce droit permet à `initialize()` d’atteindre le contrôle du
  singleton par `SELECT … FOR UPDATE`. Le code MySQL 1142 signale un défaut
  de privilèges de la fixture et fait échouer la recette. Le verdict attendu
  de `verify()` et `initialize()` reste l’absence du singleton.
- Sur les deux cibles jetables de cet oracle, relever les `CHECK_CLAUSE`
  du cycle de vie et de la supervision. Pour le protocole, le manifeste
  attend le rendu `length` et `_binary\'broker_supervision_v1\'`. Sur
  MySQL 8.4.13 au format 14, les deux antislashs sont présents dans la clause
  du dictionnaire après décodage de la sortie batch.
  Rapprocher `STATISTICS` du manifeste, dont les trois index non uniques
  explicites du cycle de vie et les clés primaires et uniques de supervision.
  Vérifier l’absence d’index implicite supplémentaire et les sept liens
  du cycle de vie et trois liens de supervision dans `KEY_COLUMN_USAGE`
  et `REFERENTIAL_CONSTRAINTS`. Sur des copies jetables des tables vides,
  ajouter séparément un index surnuméraire au cycle de vie et à la
  supervision, puis appeler `verify_unpublished` sous verrou pour attester
  le refus du manifeste d’index.
- Le prévol distingue base vide, préparation interrompue et Legacy. Pour
  `owned_preparation::owned_preflight_refuses_interrupted_and_legacy_schemas`,
  renseigner le compte opérateur dans `maintenance_username` de la configuration
  `AI_GUARD_MYSQL_OWNED_PREPARATION_QA_CONFIG`. La fixture pose la sentinelle
  Legacy et requiert aussi `INSERT` sur le schéma de recette.
  À l’installation, comparer inventaire et état durable avant/après chaque
  refus et vérifier qu’aucune instruction mutante n’a été émise sur la cible
  refusée.
- L’oracle `owned_preparation::legacy_store_refuses_uncommitted_and_owned_version_state`
  exerce le Store Legacy sur deux cibles distinctes. Il couvre base vide,
  premier DDL seul, sentinelle absente, sentinelle encore non commise puis
  version commise. Il simule la publication d’une version avec les colonnes
  historiques. La preuve d’installation exige le vrai manifeste de chaque
  format et le refus de l’ancien binaire à toutes les phases publiées.
- Exécuter `owned_fresh_source_publishes_once_and_replays_exactly` sur deux
  cibles MySQL 8.4 jetables, avec `AI_GUARD_MYSQL_OWNED_PUBLISH_14_QA_REGISTRY`
  et `AI_GUARD_MYSQL_OWNED_PUBLISH_15_QA_REGISTRY`. Utiliser le même UUID de
  serveur attendu que dans le reste de la recette. L’oracle vérifie la
  publication initiale, l’ancre en séquence 2, les trois marqueurs et la
  tête en séquence 5. Il vérifie le retour de la même tête après perte
  simulée du reçu et les refus sur demande divergente. History applique la
  même comparaison exacte de `review_authority_meta` que l’ouverture par le
  Store : la ligne n’existe qu’après une incarnation Review et égale l’autorité
  rejouée. L’oracle pose une ligne d’ancre sans incarnation, puis une ligne
  qui désigne l’ancre elle-même, et `verify_owned_audit_chain` les refuse
  sans modifier la tête ni la ligne. Une connexion indépendante reprend le
  verrou après chaque appel et vérifie l’état durable. La vérification Fresh
  refuse aussi la projection renseignée. Le témoin retire ensuite la ligne,
  ajoute un marqueur de binding Review runner et sa projection : History les
  refuse (`UnsupportedOwnedProjection`), puis accepte de nouveau la tête
  publiée une fois le marqueur, sa ligne et la tête retirés. Une ligne Review
  désignant un événement existant qui n’est pas une incarnation est refusée.
  Pour ces fixtures, le compte opérateur de recette reçoit aussi `DELETE` sur
  son seul schéma jetable. Ce droit est
  propre à la recette : il n’appartient jamais au compte d’exécution, que le
  Store refuse s’il détient `DELETE`. Les
  incarnations réelles et leur vérification History après réouverture sont
  exercées par la recette `tests/mysql_owned_runtime.rs`.
  Sur une extension du journal qui constate un refus de réservation, History
  refuse la projection worker manquante. Il retrouve la même tête après
  enregistrement de la projection correspondante.
  Exécuter le format 14 avec mot de passe et TLS, puis le format 15 avec
  mot de passe et mTLS. Le libtest appelle l’opération Rust utilisée par
  `--verify-chain`. Le lancement du CLI, la résolution de ses registres et la
  concurrence gardent leurs propres recettes. [Recettes physiques](#recettes-physiques)
