# Initialiser et maintenir les sources humaines V1

[English](README.md) · [Index d'installation](../README.fr.md) · [Accès local nominatif](../identity/README.fr.md) · [SSO](../sso/README.fr.md)

## Installer sur un Store V1 neuf

Utiliser `agentsandbox human-sources initialize-native` pour créer une
installation SQLite privée neuve. Démarrer ensuite le gateway ordinaire
avec le registre, le manifeste (`closure/manifest.json`) et la révision de contrôle publiés.
L’initialisation crée Store15 et peut inscrire un opérateur nominatif
comme administrateur de son tenant
([ensemble par défaut et ensemble exact](../identity/README.fr.md#créer-un-opérateur-nominatif-sur-un-store-sqlite-v1-neuf)). Pour un projet Compose neuf
sur volume vide, utiliser `agentsandbox up --initialize-new` avec le nom
et l’organisation de l’opérateur.
[Commandes SQLite natives](../identity/README.fr.md#native-sqlite-v1) · [Installation Compose](../local/README.fr.md#créer-la-configuration-de-la-pile)

La recette datée sur `7e14109b` couvre le vrai gateway SQLite natif et son
CLI sur macOS ARM64 en loopback, avec authentification après redémarrage.
Compose sur Docker et Podman, ainsi que Keycloak et SSO avec la V1 native,
restent à qualifier séparément. [Recette SQLite](../../engineering/VALIDATION.md#28-novembre-2026--démarrage-sqlite-natif-et-connexion-locale-après-redémarrage)

<a id="v1-backup-restore"></a>

## Sauvegarder la V1

Avant une maintenance hors ligne, arrêter le gateway, les autres
consommateurs du contrôle et les redémarrages automatiques. Sauvegarder
chaque base native de tenant avec `agentsandbox audit-backup create`, qui
écrit une copie vérifiée et son manifeste dans un nouveau répertoire privé,
puis la contrôler avec `audit-backup verify`. Conserver aussi, en privé et
avec leur provenance, le registre, le manifeste, l’enveloppe et les fichiers
de credentials. Pour Compose, conserver aussi la configuration hôte
correspondante et le reçu de source.

La remise en service d’une sauvegarde sort du périmètre V1, par la
[décision du mainteneur du 29 novembre 2026](../../engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright) : la V1 livre la
sauvegarde vérifiée seulement, et les bases locales de développement et de
recette sont jetables et peuvent être recréées. Le manifeste V1 lie chaque
Store à l’identité physique de son fichier : une copie placée au chemin
d’origine est un autre fichier et le démarrage possédé la refuse. Recopier
une sauvegarde en place n’est donc pas une restauration. Préserver
l’installation d’origine.
[Sauvegarde vérifiée](../audit-retention/README.fr.md#sauvegarde-vérifiée-dune-base-native) · [Décision](../../engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)

## Adoption et migrations historiques

Les sous-commandes pré-V1 d’adoption et de mise à niveau en place (`human-sources prepare`, `human-sources check`, `human-sources apply`, `human-sources resume-prepare`, `human-sources resume`, `human-sources upgrade-egress`, `human-sources human-rights install|resume` ainsi que l’option gateway `--human-sources-activation`) ont été **retirées et supprimées de la CLI V1**. La V1 native part d’un stockage Store15 neuf via `agentsandbox human-sources initialize-native` ou `agentsandbox up --initialize-new`, qui incluent dès la création le catalogue egress et les marqueurs `human_rights_v2` / `session_prepare_v1`.

### Adopter les sources humaines existantes

**Retiré en V1.** Les binaires pré-V1 adoptaient en place une union locale Store13/Auth4 via `human-sources prepare` / `check` / `apply` / `resume-prepare` / `resume`, publiant un artefact d’activation chargé par l’option gateway supprimée `--human-sources-activation`. La [validation logicielle datée](../../engineering/evidence/2026-11-13/human-sources-operator/README.fr.md) conserve cette trace historique. Avec un binaire V1, ne pas invoquer ces commandes supprimées ; conserver les anciennes bases archivées en lecture seule et initialiser une installation Store15 native neuve.

### Préparer un tenant pour le registre des politiques egress

**Retiré en V1.** La sous-commande pré-V1 `human-sources upgrade-egress` faisait passer une source adoptée Store14 au format Store15 avec une genèse egress deny-all. Elle est supprimée de la CLI V1 car `initialize-native` et `up --initialize-new` créent directement un Store15 avec le registre egress initialisé en mode deny-all dès la création.

### Marqueurs d'identité en place sur les bases adoptées

**Retiré en V1.** Les sous-commandes pré-V1 `human-sources human-rights install` et `human-sources human-rights resume` ajoutaient `human_rights_v2` et le catalogue complet `session_prepare_v1` sur des bases adoptées Store14/15. Elles sont supprimées de la CLI V1 car les installations V1 Store15 neuves créent automatiquement ces marqueurs et tables dès l’initialisation.

### Périmètre de validation

Les [preuves datées du parcours opérateur et du startup owned](../../engineering/evidence/2026-11-13/human-sources-operator/README.fr.md)
consignent **107 fonctions nommées uniques PASS sur la même source figée**, en
**deux campagnes distinctes : 34 puis 73**, sans fonction en échec ou ignorée ni
omission acceptée. Il ne s'agit pas d'un run de 107 tests. Le check toutes cibles
de la première campagne passe ; la seconde reprend explicitement ce résultat
sur la source exacte sans répéter le check. Chaque campagne compile les
artefacts de test sélectionnés et vérifie l'aide du CLI normal. Les preuves
consignent enregistrements réels, résultats, revue indépendante, conservation
des sources et fermeture des ressources.

Le [registre initial d'implémentation W0](../../engineering/evidence/2026-11-13/human-owned-startup/README.fr.md)
conserve sa source historique et son `NOT_RUN` au moment de l'implémentation ;
son ajout renvoie à la validation ultérieure. Les
[preuves antérieures de validation des sources](../../engineering/evidence/2026-11-13/human-source-validation/README.fr.md)
gardent aussi leurs sources et résultats limités. Ces historiques ne sont ni
réécrits ni transférés à un autre checkout.

La validation couvre le logiciel Linux ARM64 isolé, avec de vraies fixtures
SQLite privées et le comportement HTTP/CLI local. Elle ne qualifie ni coupure
électrique physique, macOS natif, workers métier ou leurs adaptateurs
Docker/Podman/Kubernetes, IdP ou fournisseur réel, frontend/navigateur, suite
complète, Clippy strict, release ou 100 workers. Le profil owned adopte
délibérément les seuls GET identité et ressources ; OIDC sélectionné reste
retenu avec ses handlers connus fermés. Approbation/lancement humain, contrôle
egress et provisionnement moderne d'identités restent hors de ce profil.
Aucun gate de production ni constat d'audit n'est clos.
