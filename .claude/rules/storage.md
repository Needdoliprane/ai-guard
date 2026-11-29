# Stockage SQL configurable

Le produit doit permettre trois profils explicites par tenant. SQLite reste le stockage local par défaut. Les deux profils MySQL distants utilisent un identifiant et un mot de passe. Le profil mTLS exige aussi un certificat client et sa clé. Tous les profils MySQL vérifient la chaîne et le nom du serveur.

Les identifiants et clés restent des références privées accessibles au gateway Rust. L’identité authentifiée détermine le tenant et son stockage. Le backend choisi reste le même en cas de panne. Une perte de l’audit durable bloque les actions qui en dépendent.

Les formats V1 sont SQLite 15/16 créés neufs et MySQL owned 14/15. Aucun format Legacy, aucune conversion ni adoption n'est admise ; SQLite 14 sort du produit. L'identité, les workloads et le registre broker vivent dans la même base que l'audit du tenant. La liaison physique d'une source MySQL (`server_uuid`, schéma canonique, hôte, port) figure dans la closure de la source humaine, couverte par chaque incarnation. Le compte d'exécution MySQL reçoit DML, TRIGGER, EVENT et SHOW_ROUTINE. À chaque ouverture, le gateway vérifie l'absence de trigger, d'event et de routine étrangers. Le compte de préparation garde seul le DDL. Un deadlock ou une attente de verrou expirée annule la transaction et ferme l'epoch.

La première installation V1 crée directement son schéma sur une cible neuve. Lors de la réouverture, ai-guard valide le schéma, le tenant et l’état durable de la seule cible configurée. Les nouveaux événements prolongent sa chaîne. La transaction met à jour la tête et les projections nécessaires à la nouvelle écriture.

Utiliser une CA autosignée dédiée pour la recette. Exécuter séparément les deux profils MySQL avec un vrai serveur et conserver les refus de mot de passe et de certificat distincts. Une connexion réussie au serveur est un prévol. La qualification ai-guard exige le parcours applicatif, les transactions et les régressions SQLite.

Lire le [contrat de stockage](../../docs/engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant) et le [cahier de tests SQL](../../docs/engineering/TEST_STRATEGY.md#stockage-sql-configurable--à-qualifier).
