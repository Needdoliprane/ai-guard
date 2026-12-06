# Lecture humaine nominative du registre workers

Cette vue d’administration lit le registre workers/brokers existant du tenant. Elle exige une identité locale nominative ou un jeton d’accès OIDC admis, un contexte **administration** proposé et la capacité explicite `read_worker_registry`. Elle couvre les métadonnées d’infrastructure du tenant authentifié ; `read_metadata`, `read_tenant_metadata`, `read_broker_registry`, administration du realm et nom de compte ne donnent aucun accès implicite. La session humaine ne reçoit aucun credential runner/viewer/broker.

## Prérequis de stockage natif V1

Les installations natives V1 créées par `agentsandbox human-sources initialize-native`, `agentsandbox up --initialize-new` ou `agentsandbox setup prepare` initialisent directement un Store15 SQLite natif doté dès la création de la lecture nominative du registre workers. L'ancienne commande `agentsandbox migrate-control` et les schémas pré-V1 1 à 14 (dont les étapes historiques 5→6→7→8→9→10) ont été retirés et supprimés en V1 ; ne pas tenter de migrer une ancienne base sur place. Conserver les anciennes bases archivées en lecture seule et partir d'une installation V1 native neuve.

## Accorder seulement l’accès tenant approuvé

L’opérateur initial créé par `initialize-native` ou `up --initialize-new` reçoit ses capacités administratives selon le contrat d’initialisation natif ; les lecteurs locaux ou appartenances OIDC supplémentaires doivent inclure explicitement `read_worker_registry` dans leur membership actif côté contrôle. Seul le contrôle de confiance/hors ligne peut introduire ou réactiver ce droit tenant ; un administrateur d’organisation peut le conserver ou le retirer via l’éditeur d’appartenances du dashboard (`manage_memberships`), jamais l’ajouter ou le réactiver.

OIDC exige aussi le plafond explicite sur claims du jeton d’accès vérifié. Ceci est un **fragment de règle unique** dans les `gateway.mapping.rules` existantes relues, pas une configuration complète ni une commande de création de rôle :

```json
{
  "claim_path": ["resource_access", "ai-guard-api", "roles"],
  "equals": "guard-worker-reader",
  "capabilities": ["read_worker_registry"]
}
```

Employer le client/claim/rôle réellement approuvé ; modifier une règle correspondante au lieu de la dupliquer. Incrémenter `gateway.mapping.revision` et redémarrer avec les mêmes données/configuration. Une capacité administrative ne va jamais dans `default_capabilities`. Membership actif et plafond sont nécessaires ensemble ; un rôle seul ne donne aucun droit et ne sélectionne aucun autre tenant. Aucun manifeste distribué de découverte/par défaut n’accorde ce droit automatiquement.

Se réauthentifier, choisir le contexte administration proposé, puis ouvrir **Workers**. Un contexte limité à ce droit ouvre cette vue sans lecture ressources, événements, brokers, export ou SSE. Retirer le droit par nouvelle révision auditée du membership ou nouveau plafond/connexion. Un refus de contexte/identité retire page, curseur et détail ; une réponse tardive ne les rétablit pas. Une révocation ne retire pas les octets déjà reçus.

## Portée, erreurs et obligations ouvertes

`GET /api/v1/human/workers` accepte `limit` (défaut 25, 1–100), un curseur opaque et la recherche serveur facultative `q=` (1–64 caractères NFC, au plus 256 positions examinées par page). La réponse fermée est bornée à 256 Kio ; la traversée à 1000 pages / 16 Mio dans la validité du contexte (au plus 300 s). Chaque page réunit autorisation, projection et reçu d’audit dans une transaction vérifiée, suivie d’une réauthentification avant publication. Les pages vides partagent les budgets humains durables F1 tenant/principal. Le reçu prouve l’enregistrement d’une lecture, ni livraison ni exécution runtime. Les curseurs sont propres à Workers, l’identité, le contexte, la version d’autorisation, la recherche et la limite.

La whitelist contient identifiants/révision, état/quota du contrôle, session déclarée, limites runtime/ressources sélectionnées et dernières métadonnées runtime observées. Elle exclut commandes, argv/env/contenu, références/noms de credentials, chemins/noms hôte/volume/conteneur et erreurs arbitraires. Les associations brokers sont la propriété historique d’un label d’autorité, éventuellement postérieure au fait worker ; elles ne prouvent pas quel broker/incarnation physique a exécuté ou inspecté. Inventaire runtime/usage inconnus restent inconnus ; aucun total tenant déduit d’une page ni facture n’est présenté.

Chargement, vide, erreur, interdit et lecture périmée restent distincts. Une panne ultérieure de transport/stockage garde la dernière page autorisée datée/périmée ; un refus d’identité/contexte/permission retire page et détails ouverts. L’actualisation de la page visible a lieu au plus toutes les30secondes, sans délai garanti de notification. Aucun canal SSE worker implicite n’est accordé. Sur `429 audit_read_budget_exhausted`/`contact_operator`, arrêter les lectures automatiques : conserver audit/politique/reçus, réparer la capacité puis utiliser le retry explicite après intervention. Un503 ne devient jamais un registre vide ou un repli viewer.

**La vue personnelle des workers reste un écart obligatoire ouvert.** Un `launch.session_id` déclaré n’établit aucune propriété humaine. La chaîne authentifiée initiateur/demande/délégation/admission doit être implémentée et qualifiée avant d’annoncer cette vue complète. Cette tranche d’administration ne qualifie ni transport des brokers distants, parcours unifié cloud/personnel complet, confinement runtime réel, capacité100 ou release production. Les fixtures logicielles ne qualifient pas un déploiement réel.

### Identifiants historiques, dates et codes de sortie exacts

Les quatre identifiants workers humains (`worker_id`, `request_id`, `attempt_id`, `session_id`) conservent le format UUID canonique du contrôle, y compris nil ; le curseur keyset Workers accepte la même position. Les identités broker, reçus de lecture et credentials gardent leurs propres contrats de validation.

Les dates runtime portent des états distincts `known|absent|unknown` : `observed_started_at_status`, puis `observed_at_status`, `started_at_status`, `finished_at_status` dans `last_observation`. `known` signifie une valeur fournie interprétable, sans preuve de chronologie cohérente, de fin réelle ou de couverture indépendante. Les valeurs connues sont en UTC canonique avec nanosecondes conservées ; les absences valent null/`absent`, les débuts runtime ininterprétables null/`unknown`, sans texte invalide brut. Le classificateur historique de début traite les débuts non positifs comme inconnus. `observed_at` n’a aucune nouvelle borne d’epoch positive ; une fin RFC3339 valide à epoch0 reste connue. Un rendu UTC connu doit tenir dans le domaine RFC3339 publié à quatre chiffres et restituer par aller-retour le même instant et les nanosecondes. Une source obligatoire valide dont l’UTC sort de ce domaine devient null/`unknown` ; un `observed_at` brut malformé reste une erreur de stockage, et `absent` n’est jamais permis pour cette source obligatoire. Une chronologie contradictoire conserve l’état InDoubt/quota du contrôle et la durée inconnue. L’UI ne calcule aucune durée depuis ces dates.

Le `exit_code` humain vaut null ou une **chaîne** décimale signée canonique bornée par i64 (`-9223372036854775808` à `9223372036854775807`). Le front valide avec BigInt et affiche la valeur exacte, sans conversion Number. Les enregistrements techniques WorkerV1/Observe originaux et leurs contrats entiers/dates restent inchangés.

## Composer les pages workers et brokers

> **Retiré en V1 :** La route composée `GET /api/v1/human/federation/workers` et l’ancien onglet **Fédération** ont été retirés en V1 native (`route_gate` renvoie `503 identity_unavailable`, le proxy dashboard bloque la route et le parseur frontend l’a supprimée en lot D-6). En V1, consulter séparément `GET /api/v1/human/workers` et `GET /api/v1/human/owned/brokers`, ou ouvrir la vue unifiée **Supervision** ([guide supervision](../supervision/README.fr.md)) qui compose les registres autorisés côté client selon le catalogue `operations` servi par Rust.

Les [preuves datées logicielles et navigateur sur fixtures](../../engineering/evidence/2026-11-07/federated-worker-ui/README.md) restent conservées à titre historique. Le transport authentifié de brokers distants et la fédération physique multi-hôtes restent hors périmètre V1.
