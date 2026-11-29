# Ouverture MySQL owned par le gateway

Proposition de raccord du 29 novembre 2026 sur `b485c29a`. Les
[décisions G06](DECISIONS.md#22-novembre-2026--mode-mysql-owned-14-et-15)
fixent le serveur, la base, le namespace, la tête vérifiée et la durée
de vie du verrou SQL. Les décisions des [25 novembre](DECISIONS.md#25-novembre-2026--g06-initialisation-mysql-owned-sur-base-neuve)
et [28 novembre](DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1)
fixent l’installation sur base dédiée neuve et la réouverture de la même cible.

Le gateway charge aujourd’hui des propriétaires SQLite liés au fichier
et à son répertoire. Le vérificateur MySQL History prouve la chaîne et
ses références Review sous `GET_LOCK`, puis ferme la connexion. Les
catalogues MySQL de cette recette comptent 12 objets de tables communs
et cinq supplémentaires au format 15. Leurs genèses et projections
ne couvrent pas encore l’identité locale et l’identité des brokers.

## Raccord proposé

1. Définir dans la configuration privée du contrôle une liaison physique
   MySQL par source. Elle réutilise les identités installation, tenant,
   source et namespace et porte le format, l’UUID du serveur, la base
   canonique et le reçu d’ancre. Le propriétaire de session retient la
   connexion SQL dédiée et son `OwnedAuditLock`. L’epoch représente
   l’autorité que détient ce propriétaire. La perte du verrou ou de la
   connexion ferme l’admission. Une reprise vérifie la même source et
   ouvre un nouvel epoch après contrôle durable.
2. Faire créer une base dédiée vierge par l’opérateur. À la première
   installation, le gateway prépare le catalogue exact sous le compte de
   préparation. Installer les genèses et projections qui permettent
   d’authentifier les identités locales et les workloads. L’activation
   vérifie l’incarnation Review liée à `control.mysql.owned.source_anchor`,
   la configuration retenue et le snapshot d’autorité recalculé depuis
   la chaîne (`snapshot_json` et `snapshot_hash`). Fixer les catalogues et
   les marqueurs 14 et 15 avant d’ouvrir ce profil. Une base partielle ou
   étrangère reste refusée. Si OIDC est configuré, Auth5 conserve sa
   source et son reçu propres, sous la même fermeture du propriétaire.
3. Ouvrir par le `TenantStore` choisi par la configuration du tenant.
   Utiliser le compte d’exécution de cette base pour contrôler la liaison,
   la chaîne et les projections nécessaires sous le verrou conservé.
   Définir et tester les droits locaux exacts qui rendent ces preuves
   observables. Les droits d’inventaire global et de DDL restent à la
   préparation. Les écritures du gateway revérifient l’epoch et l’autorité
   dans leur transaction avant de publier le reçu de l’action.

Le premier lot doit fixer le descripteur et les catalogues exacts,
les privilèges de chaque compte et l’encodage de l’incarnation Review.
Le test lance le gateway standard sur la base vierge. Une action CLI
autorisée et non destructive sous identité locale nominative produit un
reçu lié au tenant, à l’acteur et à l’événement commis. Après arrêt et
réouverture, le rejeu retrouve ce reçu et son effet unique sous la même
ancre. Une nouvelle opération prolonge la chaîne. Reprendre les couples
de recette 14/TLS et 15/mTLS. Vérifier les refus de source, de projection
et de credential et l’absence d’effet métier. Le journal d’authentification
garde les refus prévus. Vérifier la fermeture de l’epoch après perte du
verrou, le refus des anciens lecteurs et l’état intact de la seconde base.
[Recette SQL](TEST_STRATEGY.md#stockage-sql-configurable--à-qualifier)
