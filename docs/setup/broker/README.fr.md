# Broker local de confiance

[English](README.md) · [Index de configuration](../README.fr.md) · [Installation locale](../local/README.fr.md) · [Fournisseurs IA](../providers/README.fr.md)

> [!NOTE]
> **Frontière V1 native :** les anciens credentials techniques `runner` (`runner_token_file`), `broker control-info`, `--initialize-supervised-stores` et `migrate-control` (schémas SQLite 2–14) ont été supprimés en V1. Les brokers natifs V1 s'enrôlent et s'exécutent exclusivement via `initialize-native`, les bindings broker owned (`/control/api/v1/owned/brokers/*`) et `OwnedBrokerExecutionOperationV1` contre `--human-source-mode owned_sources` (Store15 / MySQL TLS ou mTLS). Voir [README.fr.md](../../../README.fr.md) et [`tests/v1_native_e2e.rs`](../../../tests/v1_native_e2e.rs).

Le broker Rust permanent possède les jobs batch dans le périmètre de contrôle de confiance. Un client soumet une demande par IPC local privé ; quitter ce client n'annule pas un job accepté. Le gateway, le dashboard et les workers restent séparés. Ni un worker ni le dashboard ne reçoivent le socket moteur, le registre du broker ou un credential runner.

Ce manuel décrit le contrat du produit complet et les commandes implémentées dans la CLI actuelle. Ce n'est pas un rapport de qualification. Consulter [l'implémentation et les écarts actuels](../../engineering/CURRENT_STATE.md), [la validation](../../engineering/VALIDATION.md) et [les gates de production](../../engineering/PRODUCTION_READINESS.md) avant de choisir une installation. En particulier, le prérequis de contrôle actif ci-dessous interdit de considérer le démarrage Compose ordinaire comme une installation complète du broker permanent.

## Préparer le périmètre de confiance

Utiliser un compte de contrôle Unix avec un binaire `agentsandbox` déjà construit, une installation Docker ou Podman choisie délibérément, les images worker préparées et un accès au gateway correspondant. Suivre le [guide local](../local/README.fr.md) pour construire les images et préparer les credentials privés. Docker et Podman sont des runtimes distincts ; un résultat sur l'un ne qualifie pas l'autre.

Le broker s'exécute sur le poste ou l'hôte de contrôle de confiance de la plateforme. Le gateway et le dashboard restent conteneurisés. Ne pas installer le broker dans un worker applicatif, monter le projet source dans un worker ou donner le moteur aux conteneurs applicatifs. Le broker exécute le programme moteur approuvé avec des arguments séparés ; les commandes métier s'exécutent dans la copie de travail du worker.

Avant de démarrer le service, préparer ces valeurs d'installation :

| Valeur | Exigence |
|---|---|
| Binaire et programme moteur | Chemins absolus du binaire relu et de l'exécutable moteur approuvé. L'identité, le contenu et les permissions du répertoire de l'exécutable sont vérifiés ; le `PATH` ambiant ne constitue pas une approbation. |
| Registre | Nouveau fichier JSON régulier privé, `0600`, dans un répertoire privé `0700` appartenant au compte de contrôle. Aucun lien ou ACL non prise en charge. Maximum 256 Kio. |
| `root` du broker et `config_dir` | Chemins absolus dédiés et bornés, hors du projet. Préserver l'état existant. Leurs répertoires privés et les identités retenues sont vérifiés. |
| Origine gateway | Origine réellement autorisée : HTTPS, ou HTTP loopback pour une installation locale délibérée, sans credential, chemin, querystring ou fragment. |
| Tenant et namespace | Véritables `tenant_id` et `control_namespace_uuid` renvoyés par le contrôle authentifié, comme indiqué ci-dessous. Les chaînes du registre sont des attentes, pas des droits d'identité. |
| Fichiers runner | Sources de credentials privées `0600` existantes, avec parents privés. Référencer leurs chemins ; ne jamais afficher leur contenu ou le placer dans les arguments d'une commande. |
| Endpoint moteur | URL explicite de socket Unix local absolu, par exemple `unix:///absolute/engine/docker.sock`. Podman accepte `local` sur un hôte natif Linux ou FreeBSD. Utiliser le compte prévu pour les jobs. |
| Racines source et export | Répertoires autorisés existants, avec propriétaire, permissions et ascendance sûrs. Les arbres source et export sont disjoints. Les racines d'export sont aussi physiquement séparées du stockage broker/configuration. Éviter les racines larges contenant des données de contrôle. |

Le fonctionnement rootless est l'exigence normale. `allow_rootful_runtime: true` est une exception délibérée pour une installation qui en a besoin, y compris certaines configurations Docker Desktop qui ne déclarent pas de fonctionnement rootless. Ce n'est pas une équivalence d'isolation. Garder `network: "none"` sauf si un profil de job relu séparément exige un accès sortant.

## Exiger un contrôle compatible et actif

Les RPC du broker authentifient de nouveau leur credential **présenté** avec `GET /control/api/v1/control/protocol` sur l'origine publiée. Le broker exige `role: "runner"`, le tenant et le namespace configurés, `schema_version` 3 à 13 et le protocole `broker_supervision_v1`. Submit, approve, resume et export exigent aussi `active: true`. Status, list, recovery-status et cancel peuvent s'authentifier auprès d'un contrôle compatible inactif. Leurs autres dépendances et vérifications de sûreté restent applicables. Un même UID Unix donne accès au transport. Le gateway authentifie le tenant.

> **Section historique (retirée en V1) :** `broker control-info` et `migrate-control` ont été retirés avec les credentials techniques partagés et les schémas Legacy (<= 14). Sur une installation native V1 `owned_sources`, ignorer cette section historique et utiliser `agentsandbox human-sources initialize-native`, `agentsandbox human-sources broker-identity enroll`, `agentsandbox broker source-identity` et le [profil d'exécution owned](#configurer-un-profil-dexécution-owned) ci-dessous.

Référence historique uniquement (non acceptée par la CLI V1) : lire les vrais tenant, namespace, rôle et état de supervision sur une ancienne base schéma3–13 :

```sh
"/absolute/path/to/agentsandbox" broker control-info \
  --gateway "http://127.0.0.1:8787" \
  --token-file "/absolute/private/ai-guard/credentials/runner"
```

Cette lecture ne nécessite ni registre ni broker démarré. Elle affiche les métadonnées validées du contrôle en JSON, dont `schema_version`, `active` et les `protocols` disponibles. Un succès confirme une lecture authentifiée des métadonnées ; vérifier séparément les prérequis de contrôle actif ci-dessus. Ce diagnostic utilise explicitement l'API publique authentifiée existante : un viewer peut lire les métadonnées de son tenant avec le rôle `viewer`. L'exécution broker utilise le protocole runner distinct ; le diagnostic ne donne aucun accès à ce canal et ne sert pas de repli après son refus. Le schéma2 possède déjà un namespace et est annoncé inactif. Authentification, fichier de credential non sûr et réponse incompatible/indisponible produisent un code non nul ; le credential n'est jamais affiché. Si une métadonnée contient ce credential, la commande refuse la sortie au lieu de réécrire l'identité.

Ne pas deviner le namespace, recopier un UUID de test, choisir un autre tenant dans le registre ou coller un runner dans le dashboard. Le `runner_token_file` configuré sert à la réconciliation autonome du broker ; il ne remplace pas l'authentification d'une requête client. Le `--token-file` du client désigne le credential présenté pour cette requête.

Les fichiers Compose locaux standards démarrent le contrôle schéma2. `/healthz` établit seulement la disponibilité du service. Ni une stack saine ni `init` n'établissent le protocole de supervision ou une autorité d'exécution fraîche. Le [bootstrap exclusif existant pour des bases de contrôle supervisé neuves](../../operations.md#initialiser-un-contrôle-de-supervision-neuf) utilise l'option gateway `--initialize-supervised-stores BACKUP_ROOT`, avec destinations de bases absentes, sauvegardes privées vérifiées et fichiers de credentials existants. Il doit être intégré au déploiement conteneurisé du contrôle par l'opérateur ; ce guide broker ne fournit pas de profil Compose schéma3.

Une limite essentielle concerne la reprise : une réouverture ordinaire d'une base schéma3–12 conserve son namespace en maintenance inactive. Réutiliser l'option de bootstrap sur cette base refuse le démarrage. Une procédure de réactivation sûre n'est pas actuellement livrée. Préserver bases, sauvegardes et preuves runtime ; ne pas supprimer une base, modifier les métadonnées d'activation ou créer des identités de remplacement pour contourner cet état. `broker resume` réconcilie un job et ne peut pas réactiver le contrôle. La CLI actuelle n'a pas de commande `broker init`, `broker doctor` ou d'installation de service OS.

### Conserver l'origine gateway en choisissant le transport de contrôle

Le [transport de contrôle](../../engineering/INGRESS_CONTROL_TRANSPORT.md) utilise un chemin explicite `/control/` sur la même origine gateway publiée. Les profils Compose mis à jour utilisent le `--control-listen` facultatif du gateway sur le port interne 8788 et le `--control-upstream http://gateway:8788` requis de l'ingress, sans autre port hôte ni credential propre au relais. Identité, tenant, autorité et claims consommés restent issus des contrats Rust existants. L'authentification précède les budgets d'opération runner/présence séparés du tenant ; le listener n'active pas la supervision et ne migre pas le stockage.

Garder `gateway` dans le registre et `--gateway` dans le CLI comme origines **sans `/control`** ; les clients l'ajoutent. Aucun champ n'est ajouté aux plans fermés 1/2/3. Identité runner, admission, décisions, lectures/écritures de contrôle typées et faits de contrôle de confiance utilisent explicitement ce canal. La présence broker possède ses trois routes bornées et conserve le même Pending et l'identité d'opération, sans droit runner. L'ingestion ordinaire et les lectures publiques génériques restent publiques. L'outbox broker mixte demande encore une provenance durable ; le kind/source ne peut promouvoir son historique. Les commandes au premier plan conservent leurs prérequis et limites de qualification indiqués.

Mettre à jour ensemble CLI, gateway et ingress. Un ancien gateway sans route de contrôle est refusé sans repli public. Préserver le même Pending et la même identité d'opération après un résultat de transport inconnu. Seuls les GET admissibles du moniteur après ACK acceptent le DTO fermé avec 502/504 cohérent ; erreurs de protocole, réponses malformées et 503 d'audit restent des erreurs. Cela n'ajoute aucun réessai aux mutations, starts, claims ou audits obligatoires, et le callback de démarrage garde une tentative. Le gel SDK v2 passe [22 fonctions logicielles ciblées et la compilation toutes cibles](../../engineering/evidence/2026-11-07/control-clients/README.md), avec avertissements conservés ; les [contrôles composés du contrôle et de la reprise](../../engineering/evidence/2026-11-07/control-recovery-composition/README.md) passent aussi 52 fonctions logicielles et la compilation toutes cibles. Voir le [guide local](../local/README.fr.md#transport-explicite-de-contrôle) pour les options de déploiement ; runtime, FD/TCP et qualification H de bout en bout restent distincts.

### Mettre à jour le stockage explicitement

> **Section historique (retirée en V1) :** `migrate-control` n'existe plus dans la CLI V1 ; les installations natives V1 démarrent neuves sur Store15 via `agentsandbox human-sources initialize-native` (voir [profil d'exécution owned](#configurer-un-profil-dexécution-owned)).

Arrêter le gateway et tous les brokers/consommateurs de la base du tenant, y compris les redémarrages automatiques. `migrate-control --target-version` accepte la version suivante exacte entre 2 et 12 ; son défaut reste 2. Utiliser une sauvegarde neuve distincte pour chaque étape. Le schéma5 ajoute l'audit nominatif obligatoire des lectures, décrit dans le guide [accès local nominatif](../identity/README.fr.md). Le schéma6 ajoute bindings workload, registre des brokers, relais dirigé et plancher UTC durable ; suivre le [guide workload](../workloads/README.fr.md) pour la migration explicite5→6, les budgets d'audit protégés et les contrats HTTP par rôle. Cela ne raccorde pas les workers à un transport runtime et n'active pas la supervision. Pour une ancienne source schéma3 pré-V1 :

```sh
"/absolute/path/to/agentsandbox" migrate-control \
  --data "/absolute/private/ai-guard/audit.sqlite" \
  --tenant-id "<configured-tenant-id>" \
  --backup "/absolute/private/ai-guard/audit-before-identities-v4.sqlite" \
  --target-version 4 --max-events 100000 \
  --confirm-control-stopped
```

Mettre à jour ensemble les lecteurs gateway et broker avant d'ouvrir le schéma4. La sauvegarde vérifiée, les anciens événements, le namespace, la liaison tenant et les claims consommés sont préservés ; un ancien binaire refuse le nouveau schéma. Migration/réouverture n'activent pas une supervision inactive. Le schéma4 prépare le stockage d'identité humaine et de permissions ; il ne crée pas de compte, n'attribue pas les anciens événements à une personne, ne transforme pas une clé technique en credential humain et n'effectue pas de connexion OIDC. Conserver backups et rapports après un échec et enquêter avant de choisir une nouvelle destination. Voir la [maintenance hors ligne](../../operations.md#répertoire-sqlite-privé) pour la sauvegarde vérifiée et les limites de restauration.

### Lire les brokers enregistrés après migration7

Le schéma7 ajoute la lecture humaine du registre brokers existant du tenant par `GET /api/v1/human/brokers`. Suivre la [procédure exacte5→6→7 avec sauvegardes](../workloads/README.fr.md#activer-la-lecture-nominative-du-registre-brokers), y compris pour une base setup SSO en5. La migration utilise la même base tenant et ajoute son marqueur de capacité d'audit sans activer la supervision. Les lecteurs acceptant7 conservent la compatibilité5/6 ; mettre gateway, clients broker/STOP et dashboard à jour ensemble avant d'ouvrir7. Cela ne délivre aucun nouveau claim et ne contourne ni réouverture inactive ni écarts de fencing/reprise.

La vue **Brokers** exige la capacité administration explicitement accordée `read_broker_registry` ; le [guide nominatif](../identity/README.fr.md#autoriser-la-lecture-nominative-du-registre-brokers) couvre création, mutation du membership, retrait et reprise. Elle montre l'infrastructure du tenant indépendamment de l'accès aux ressources `read_tenant_metadata`, filtré par organisation. SSO exige membership et plafond configuré sur claims. Ne jamais envoyer de credential runner au navigateur.

Les lignes proviennent de vraies [opérations authentifiées binding/grant/heartbeat](../workloads/README.fr.md#autoriser-un-broker-et-interpréter-son-heartbeat). Pour publier la présence du service au premier plan, configurer explicitement `presence_file` dans son profil wire2 selon le [guide de présence](PRESENCE.fr.md) et l'[exemple typé](examples/presence.json). Les profils sans ce champ ne publient pas automatiquement. Un bail courant enregistre une déclaration du broker et sa réception par le gateway, pas une inspection runtime ou la santé des workers ; une entrée périmée/révoquée n'arrête pas un runtime et ne libère pas de quota. Préserver incarnation et heure de réception d'un ancien heartbeat pour le diagnostic.

Ce registre humain diffère de Registry2 privé ci-dessous et de la liste de jobs IPC `broker list`. Il n'expose ni grant brut ni ID/digest de credential, ne fournit ni export, fédération workers ou accès moteur au frontend. Un refus cumulatif d'audit exige de préserver base/politique et réparer la capacité avant une tentative explicite, sans supprimer l'audit ou réinitialiser le contrôle. Cette vue ne qualifie pas la production et ne réactive pas la supervision.

## Écrire le registre opérateur privé

`broker serve --config` charge ce registre pour faire appliquer le moteur, l’image, la politique, les racines de fichiers et les références fournisseurs. Le flag client `--broker-config` résout la cible IPC et le fichier de jeton du profil choisi. Les commandes lisent les valeurs du registre directement dans le fichier JSON. Le serveur reste seul à appliquer ces contrôles. `--profile` sur les commandes clientes du broker et `--broker-profile` sur `run` sélectionnent un `id` du registre. La politique de décision est définie par `policy_profile`.

Ce qui suit est un **template complet du registre wire version2 owned V1** pour une nouvelle installation Docker (pour Podman, définir `"runtime": "podman"`, `"runtime_program": "/absolute/approved/podman"`, `"runtime_endpoint"` vers votre socket Podman ou `"local"`, et `"prearmed_start_profile": { "version": 1, "mode": "podman_minimal" }`). Remplacer toutes les valeurs `<...>` et toutes les références `/absolute/...` par celles de l'installation relue avant de le charger. Les placeholders UUID doivent devenir des UUID non nuls ; `installation_id` est nouvellement attribué à cette installation, `tenant_id` et `control_namespace_uuid` proviennent de la fermeture owned (`human-sources initialize-native`) et `presence_file` désigne la configuration de présence owned du broker enrôlé. Aucun `runner_token_file` ni aucune valeur brute de credential ne doit figurer dans ce JSON.

```json
{
  "version": 2,
  "installation_id": "<new-installation-uuid>",
  "root": "/absolute/private/ai-guard/broker-state",
  "max_enforcer_slots": 8,
  "max_recovery_stop_owners": 0,
  "profiles": [
    {
      "id": "strict-docker",
      "gateway": "<actual-gateway-origin>",
      "tenant_id": "<tenant-id-from-owned-closure>",
      "control_namespace_uuid": "<namespace-uuid-from-owned-closure>",
      "config_dir": "/absolute/private/ai-guard/config",
      "owned_execution": true,
      "presence_file": "/absolute/private/ai-guard/broker/owned-presence.json",
      "runtime": "docker",
      "runtime_program": "/absolute/approved/docker",
      "runtime_endpoint": "unix:///absolute/engine/docker.sock",
      "image": "<prepared-worker-image-reference>",
      "policy_profile": "strict",
      "network": "none",
      "allow_rootful_runtime": false,
      "max_timeout_seconds": 30,
      "allow_capture_output": false,
      "managed_clients": false,
      "providers_file": null,
      "manual_credential_file": null,
      "source_roots": ["/absolute/data/projects"],
      "export_roots": ["/absolute/data/exports"],
      "launch_sources": [
        {
          "launch_target_id": "<native-launch-target-uuid>",
          "source": "/absolute/data/projects/<project>"
        }
      ],
      "prearmed_start_profile": {
        "version": 1,
        "mode": "docker_minimal"
      }
    }
  ],
  "additional_control_secret_files": []
}
```

> [!NOTE]
> **Historique (supprimé en V1) :** Les anciens templates Registry v1/v2 pré-V1 omettaient `owned_execution` et utilisaient `"runner_token_file": "/absolute/private/ai-guard/credentials/runner"` avec des clés techniques partagées `runner`. Les clés partagées `runner` sont supprimées en V1 ; utiliser `"owned_execution": true`, `presence_file`, `launch_sources` et `prearmed_start_profile` (`docker_minimal` ou `podman_minimal`) comme ci-dessus.

Tous les objets registre/profil/profil de démarrage refusent les champs inconnus. Registry2 exige `prearmed_start_profile` dans **chaque** profil. Sa forme fermée contient exactement `version: 1` et `mode: "docker_minimal"`, `mode: "podman_minimal"` ou `mode: "legacy"`. Choix absent, version/mode/champ inconnu, `docker_minimal` avec Podman et `podman_minimal` avec Docker sont des erreurs, jamais des demandes de repli.

Pour un gateway utilisant une AC privée, les profils Registry2 acceptent la
référence absolue facultative `gateway_ca_bundle_file` de l'[exemple opérateur
consommé par les tests](examples/gateway-trust.json). Fournir uniquement des
certificats publics PEM : au plus 64 Kio et 1–8 certificats ; clés privées, autres
sections PEM, fichier malformé ou absent sont refusés. Un bundle explicite exige
un gateway HTTPS et remplace les racines intégrées pour le client d'audit de ce
profil. Les validations de chaîne et de nom serveur restent actives, sans proxy,
redirection, repli HTTP ou acceptation universelle. Champ absent ou `null`
conserve la confiance HTTPS intégrée et le comportement HTTP loopback existants.
Registry1 n'accepte pas ce champ.

Le broker charge le bundle avant d'ouvrir l'IPC et conserve un snapshot immuable
de confiance dans le registre. Le même client d'audit l'utilise pour vérifier
l'identité runner puis pour les requêtes/événements suivants. Remplacer le
fichier source ne recharge aucun registre ou client actif ; une nouvelle
lecture du registre valide à nouveau ce fichier et refuse le matériel invalide.
Relire les changements de confiance avant de redémarrer le service. La référence
ne contient aucune valeur de credential et n'accorde aucun droit tenant,
worker, exécution ou registre brokers.

Ce réglage est indépendant de `ca_bundle_file` de la présence : aucune des deux
configurations n'hérite de la confiance de l'autre. Si les deux demandent des
racines privées, les déclarer explicitement avec le bundle relu pour chacune.
Les tests TLS locaux ne qualifient ni PKI entreprise, ni rotation/révocation de
certificats, ni fédération physique multi-hôtes ; provenance et fraîcheur des
brokers/workers conservent leurs limites existantes.

Registry1 conserve son schéma fermé initial et le comportement Legacy ; il
n'accepte ni `prearmed_start_profile` ni `gateway_ca_bundle_file`. Registry2 peut
sélectionner Legacy explicitement avec le **fragment suivant à l'intérieur d'un
profil**, qui n'est pas un registre complet :

```json
"prearmed_start_profile": { "version": 1, "mode": "legacy" }
```

Pour une nouvelle configuration Docker, sélectionner explicitement `docker_minimal`, comme dans le template complet. Il donne au start Docker préarmé sa propre configuration cliente minimale privée au lieu de réutiliser silencieusement celle du Docker hôte. Le broker crée et lie ce matériel avant acceptation ; l'opérateur ne crée ni ne modifie ses fichiers internes. Ce choix ne retire ni autorisation centrale, ni audit obligatoire, ni contrôles moteur ou confinement, et ne promet pas le fencing d'un start déjà ambigu.

| Champ du registre | Sens et bornes |
|---|---|
| `installation_id`, `root` | Identité stable d'installation et racine privée d'état durable. Les remplacer ne reprend pas une installation existante. |
| `max_enforcer_slots` | S : 1–1024 cellules natives Original/pré-Arm partagées par le service ; les helpers consomment aussi cette capacité. La reprise peut utiliser les cellules S disponibles. Ce n'est pas un nombre de workers qualifié. |
| `max_recovery_stop_owners` | W : 0–1024 cellules STOP natives supplémentaires, défaut 0. Pour W>0, une reste réservée au rattrapage ; capacité permanente de reprise S + max(W−1, 0). Ajoute des ressources runtime/thread/mémoire, aucun droit de start. |
| `provider_activity` | Facultatif `{"max_events": N, "max_bytes": B}` : budget par session de l'activité fournisseur live, 1–5000 événements et 65536–8388608 octets ; défaut 1000 événements et 2 Mio. La borne de l'arriéré non livré suit au cinquième des événements et au quart des octets. Un budget invalide refuse le chargement du registre. Le dimensionner face à l'audit du tenant avec `ai-guard-diagnose --max-events N --activity-max-events N --activity-max-bytes B` ; voir le [guide fournisseurs](../providers/README.fr.md#suivre-lactivité-du-fournisseur-en-direct). |
| `profiles`, `id` | 1–32 profils ; IDs uniques de 1–80 lettres/chiffres ASCII/`_`/`-`. |
| `policy_profile`, `network` | `strict`, `review` ou `observe` ; `none` ou `bridge`. Bridge est une connectivité sortante, pas une liste de destinations autorisées. |
| `max_timeout_seconds`, `allow_capture_output` | Durée de 1–86400 secondes ; la capture doit être activée ici pour qu'un client puisse la demander. Sans durée demandée, Submit utilise le minimum entre 300 secondes et cette limite. |
| `managed_clients`, `providers_file` | La sélection gérée exige `true` et un chemin absolu explicite de registre fournisseur. Voir le [guide fournisseur](../providers/README.fr.md). |
| `manual_credential_file` | Entrée facultative absolue et privée de credentials pour commandes manuelles ; `null` n'en fournit aucune. Ce n'est pas un fichier runner. La sélection gérée utilise plutôt son credential fournisseur sélectionné. |
| `source_roots`, `export_roots` | 1–8 chemins absolus bornés dans chaque liste, soumis aux contrôles d'autorisation et du filesystem physique. |
| `additional_control_secret_files` | Au plus 16 références absolues supplémentaires de credentials privés de contrôle pour exclusions et contrôles de secrets. Ni liste de credentials worker ni scanner universel de secrets. |
| `presence_file` | Chemin absolu privé facultatif vers le JSON Presence V1, profils wire2 seulement ; voir [autorité, stockage et reprise](PRESENCE.fr.md). N'émet pas de credential, n'accorde pas d'autorité et n'active pas la supervision. |

Tous les chemins de contrôle sont absolus, de 4096 octets et 64 composants au plus. Garder registre, credentials de contrôle, entrées fournisseurs et données broker hors des arbres source/export. Un credential de contrôle manquant ou dangereux ferme les nouveaux travaux métier ; emprunter la clé d'un autre profil ne le répare pas. La configuration est chargée au démarrage et les fichiers retenus sont revalidés. Modifier un registre vivant n'est pas un rechargement à chaud et peut faire échouer les requêtes.

### Configurer un profil d'exécution owned

Une installation native owned exécute ses sessions sans clé runner ni viewer. Ce choix est explicite dans un profil Registry wire2 : `"owned_execution": true`, sans `runner_token_file`, avec un `presence_file` qui désigne la présence owned d'un broker enrôlé ([guide de présence](PRESENCE.fr.md)). Chaque échange de ce profil avec le plan de contrôle utilise alors le binding owned propre à ce broker ; le plan de contrôle l'authentifie sur chaque route d'exécution owned. Enrôler ce broker avec `--authority-id` égal à un UUID canonique et `--runtime-kind` égal au runtime du profil : cette autorité enrôlée est l'autorité runtime de chaque lancement que le profil prépare, et un profil dont l'autorité enrôlée n'est pas un tel UUID n'obtient pas de canal d'exécution owned. Un seed d'autorité runtime déjà retenu avec une autre autorité est refusé, jamais réécrit. C'est le cas lorsque le `config_dir` du profil contient un seed créé plus tôt pour le même endpoint runtime avec une autorité aléatoire, par exemple par un profil historique : le journal du job enregistre alors `failure_observed` avec la phase `workspace_preparation` et le code `unavailable`, et rien ne démarre. Le remède est un `config_dir` neuf pour le profil owned ; les bases de développement et de recette sont jetables. Le **fragment à placer dans un profil** ci-dessous associe les cibles de lancement natives à leur répertoire source :

```json
"owned_execution": true,
"presence_file": "/absolute/private/ai-guard/broker/owned-presence.json",
"launch_sources": [
  {
    "launch_target_id": "<native-launch-target-uuid>",
    "source": "/absolute/private/ai-guard/projects/<project>"
  }
]
```

| Champ | Signification et bornes |
|---|---|
| `owned_execution` | `true` sélectionne le binding owned pour toute exécution de ce profil. Un tel profil refuse `runner_token_file`, `providers_file`, `manual_credential_file`, `managed_clients: true`, `relay`, `egress`, `legacy_named_sources` et tout réseau autre que `none` ; l'absence de `presence_file` est refusée aussi. Un profil owned exige `prearmed_start_profile` en mode `docker_minimal` (pour Docker) ou `podman_minimal` (pour Podman) ; il ne partage jamais son `config_dir` avec un profil historique du même registre. Un profil sans ce champ conserve son `runner_token_file`. |
| `launch_sources` | Profils d'exécution owned seulement : au plus 64 `launch_target_id` distincts et non nuls, chacun avec un répertoire source absolu situé dans `source_roots`. La révision n'est pas épinglée : chaque lancement engage la sienne, et l'identité de source qu'il porte doit correspondre au répertoire rouvert à la préparation. |

Le client local de ce profil utilise l'enveloppe IPC version 2, qui ne porte aucun champ credential ; l'écoute privée n'accepte que l'utilisateur système du broker. La version 2 admet `execute_launch` avec un `launch_operation_id`, `export` (avec revalidation des droits `LaunchSession` et `Export` à la demande, à l'armement et au claim du helper), les lectures `status`, `result` et `list`, et `cancel` comme STOP local d'urgence. Soumission, approbation, reprise et récupération restent refusées sur ce profil jusqu'à leurs tranches natives (un service en reprise seule refuse aussi `execute_launch`, `export`, `status`, `result` et `list` avec `needs_reconciliation`). `execute_launch` lit le matériau de lancement que le plan de contrôle sert au seul broker désigné. Il vérifie le broker, le profil, le namespace de contrôle, l'échéance et les valeurs fournies par ce profil (image, profil de politique, runtime, réseau `none`, durée et capture). Il réserve ensuite une seule opération de journal par lancement, dérivée de l'installation, du profil et du lancement. Répéter la commande après une réponse perdue rend le même résultat du journal, sans seconde lecture, préparation ni démarrage. Avec les membres de décision owned raccordés (`OWNED_DECISION_MEMBERS_AVAILABLE = true`), la réservation poursuit vers la porte de démarrage, la préparation de la source et l'exécution supervisée ; si un build désactive les membres de décision owned, elle échoue fermé par un rejet durable `decision_unavailable` avant la porte de démarrage.

| Refus de `execute_launch` | Cause |
|---|---|
| `invalid_input` | Identité de lancement nulle, ou requête invalide côté plan de contrôle. |
| `not_found` | Le plan de contrôle ne connaît pas ce lancement pour ce broker : absent, d'un autre tenant, ou désigné à un autre broker, y compris par une révision ultérieure de la cible. |
| `forbidden` | Le matériau désigne un autre broker ou profil, nomme une cible que ce profil n'associe pas, ou la concession courante ne déclare aucune autorité du runtime du gabarit. |
| `conflict` | Le lancement est clos (cible reprovisionnée ou désactivée, session arrêtée, échéance passée, initiateur qui n'a plus le droit) ou diffère des valeurs de ce profil. |
| `unauthorized`, `incompatible_control` | Le binding owned n'est pas authentifié, ou le protocole, le format ou la supervision du contrôle n'admet pas l'échange. |
| `unavailable`, `busy` | Une dépendance du gateway, de l'audit ou du broker est indisponible ou saturée : réessayer le même lancement. |

Les diagnostics vont sur la sortie d'erreur du broker, sans aucun credential : `{"component":"broker_owned_execution","event":"binding_unavailable","reason_code":…}` lorsqu'un profil owned n'obtient pas de canal d'exécution au démarrage (`presence_channel`, `enrolled_authority` ou `profile_binding`) ; `launch_admission_refused` avec l'étape `decision_member` (si les membres de décision owned sont désactivés) ou `start_gate` ; `native_launch_refused` et `native_stop_refused` lorsque le relevé des boîtes écarte un lancement ou un STOP avec un code non réessayable ; et `owned_job_unsettled`, qui clôture le service, si un profil owned détenait un jour un job accepté qu'aucun chemin owned ne pourrait régler.

Avant de provisionner une cible native, lire l'identité opaque de la source qui lui est associée. La commande lit seulement le registre privé et le répertoire source :

```sh
agentsandbox broker source-identity \
  --broker-config /absolute/private/ai-guard/broker-registry.json \
  --profile <owned-profile-id> \
  --launch-target-id <native-launch-target-uuid>
```

Recopier son `source_identity_hash` dans la section `execution` de la cible ([guide du contrôle de session](../session-control/README.fr.md#provisionner-une-cible-de-session-native)). Ensuite, broker démarré, exécuter un lancement engagé avec le même registre. Le client envoie l'enveloppe version 2 et ne lit aucun fichier de clé :

```sh
agentsandbox broker execute-launch \
  --broker-config /absolute/private/ai-guard/broker-registry.json \
  --profile <owned-profile-id> \
  --launch-operation-id <launch-operation-uuid>
```

`broker status`, `broker result` et `broker list` avec les mêmes `--broker-config` et `--profile` lisent le journal de ce profil.

Pendant son service, le broker relève toutes les 2 secondes la boîte des lancements et la StopInbox de chaque profil owned. Un lancement ouvert qui lui est désigné s'exécute comme le ferait `execute_launch`. Le STOP humain d'un lancement qu'il a accepté devient l'annulation durable de ce job, avec un identifiant de commande lié au STOP, avant sa remise au gardien Full3 ; un lancement jamais accepté (jamais réservé, rejeté ou interrompu avant son acceptation) n'exige rien, puisque son matériau est fermé. Chaque entrée est réglée, refusée ou différée : une entrée refusée est signalée une fois (`native_launch_refused`, `native_stop_refused`) puis passée ; une entrée différée (occupé ou indisponible, réservation encore en cours, STOP qui exige un rapprochement) est réessayée à un relevé suivant, au plus 64 par boîte, sans jamais bloquer les entrées qui la suivent ; une liste pleine arrête la page avec `owned_inbox_backlog_full`. Un échec de lecture d'une page est signalé une fois par cause (`owned_inbox_unavailable`), par exemple après une concession révoquée. Tant que le service est clôturé ou s'arrête, il continue de relever la StopInbox et ne relève plus les lancements ; un service en reprise seule ne lit aucun état de présence et n'ouvre aucun canal owned, si bien qu'il ne consomme aucun STOP humain : un STOP engagé au gateway reste dans la StopInbox et est consommé dès que le broker quitte la reprise, et pendant la reprise le STOP est le STOP local d'urgence ci-dessous. Un redémarrage relit les deux boîtes ; chaque étape se rejoue depuis le journal.

`broker cancel --broker-config … --profile <owned-profile-id> --operation-id <job>` est le STOP local d'urgence : l'écoute privée n'admet que l'utilisateur système du broker, l'annulation est durable avant sa remise, elle est attribuée au contrôle local de confiance (déclaré). Son rapprochement avec l'audit central au retour du gateway n'est pas implémenté : jusqu'à cette tranche, seul le journal du job l'enregistre. Le journal du job enregistre chaque annulation native avec son origine : `{"kind":"trusted_control_local","local_uid":<uid>}` pour cette commande, `{"kind":"human_stop","stop_operation_id":<uuid>}` pour un STOP lu dans la StopInbox. C'est le chemin d'enregistrement qui la fixe, jamais l'identifiant de commande : répéter une commande sous une autre origine est un conflit, si bien qu'une annulation locale n'est jamais enregistrée comme un STOP humain. L'employer quand le STOP du gateway répond `503 audit_unavailable` ([contrôle de session](../../engineering/SESSION_CONTROL.fr.md#arrêter-une-session-native)). Il ne démarre, n'exporte ni n'approuve rien.

**Activité fournisseur d'un profil owned.** Le dictionnaire du broker contient le bearer owned de sa présence avant la construction du canal d'exécution : `OwnedActivitySink` masque chaque lot qu'il transmet (par `OwnedExecutionClient::post_worker`) et le canal filtre chaque réponse positive qu'il lit avec ce dictionnaire ainsi que les secrets fournisseurs du job ; le gateway refuse aussi, avant de rien enregistrer, un lot qui contient le bearer du broker ou l'un des secrets propres au gateway. Le dictionnaire est fixé au démarrage du broker : après un nouvel enrôlement, redémarrer le broker, en sachant qu'une valeur égale à l'ancien bearer n'est plus masquée dans ce qu'il collecte ensuite. Le transmetteur signale un lot qu'il ne peut pas livrer sur la sortie d'erreur du propriétaire sous la forme `provider_activity phase=delivery state=<s> [reason=<r>] [code=<code d'exécution>] [gateway_http=<n>] [unconfirmed_events=<k>]` : `code=` n'apparaît que pour un refus portant un code d'exécution fermé (`owned_execution_*`, jamais un texte distant), `gateway_http` apparaît quand le gateway a répondu par un statut, `unconfirmed_events` apparaît quand le décompte du spool a été vérifié, et `reason` n'est omis que pour un refus legacy à statut seul du runner. Agir selon l'état affiché (classe de reprise entre parenthèses, [tableau](../federation-control/README.fr.md)) :

- `state=retained` ou `state=unknown` (`retry_same_operation`, `reconcile_same_operation` : gateway indisponible, budget d'ingestion épuisé, réponse retenue ou perdue) : rien à faire ; le transmetteur rejoue le même lot. Le premier refus temporaire ou de transport est signalé une fois, y compris `reason=transport_unavailable` pour une réponse perdue en transit ou que le broker ne peut pas lire (type de média, taille ou redirection, sans `gateway_http` lorsqu'aucun statut HTTP n'a été reçu) et `reason=temporary` avec `code=` lorsqu'un refus d'exécution en porte un (`owned_execution_unavailable`, `owned_execution_response_withheld`).
- `state=waiting reason=wait_for_operator` (`wait_for_operator` : `code=owned_execution_audit_unavailable`, `owned_execution_supervision_inactive`, `owned_execution_source_rebuild_required`, …) : rétablir la condition du gateway (capacité d'audit du tenant, supervision active, source reconstruite). Le budget d'audit propre au gateway, `429 audit_read_budget_exhausted`, `audit_write_budget_exhausted` ou `audit_workload_budget_exhausted` (répondu avec `retry_action` `contact_operator`, sans `code=`), est la même condition d'opérateur et est signalé dans cet état aussi. Le transmetteur réessaie toutes les 30 secondes jusqu'à l'échéance de vidage de la session.
- `state=blocked reason=stop` (`contact_operator` : `code=owned_execution_forbidden`, `owned_execution_invalid_request`, un conflit, un horizon archivé), ainsi que les blocages propres au broker sans `code=` : `reason=local_contract` (le lot n'a jamais quitté le broker), `reason=unacknowledged` (une réponse qui n'acquitte pas le lot) et `reason=unrecognized` (y compris toute enveloppe d'un autre profil). Le lot ne peut pas être enregistré tel quel : conserver intacts le spool du broker et l'audit du tenant comme preuves, arrêter la session si besoin et signaler la ligne telle qu'affichée, avec son `code=` lorsqu'il est présent.

Après l'échéance de vidage ou tout état bloqué, le lot reste dans le spool avec son marqueur. Il n'est rejoué, pendant 30 secondes au plus, que lorsque le broker reconduit le même job non réglé jusqu'à sa phase terminale lors d'une exécution ultérieure, avec sa racine d'activité configurée, un client pris en charge et un spool qu'il peut rouvrir ; ce qui reste non livré est signalé comme activité terminale non confirmée, jamais comme une livraison complète. La reprise des jobs owned relève d'une tranche suivante : d'ici là, un lot retenu reste dans le spool comme preuve et n'est pas livré automatiquement. Ne jamais modifier, tronquer ni supprimer les fichiers du spool pour débloquer une exécution.

**Limite :** l'écoute refuse tout pair d'un autre utilisateur système, mais un pair refusé arrête tout le service du broker : après une connexion refusée, le service clôture les nouveaux démarrages et finit par un arrêt dégradé, en gardant son propriétaire et son bail. Un utilisateur d'un autre compte qui atteint le socket, ce que les répertoires privés ne laissent qu'à root, peut donc arrêter le broker. L'échec est fermé et ce pair n'est jamais admis ; c'est une exposition au déni de service par root sur cet hôte, pas un gain de privilège. Une régression réservée à la QA reproduit le refus avec un pair root sous Linux ; elle est `NOT_RUN` tant que son étape n'a pas tourné.

**État actuel :** le profil owned, l'entrée IPC, la décision et la réservation supervisées, l'exécution Docker native, l'export audité (autorité `LaunchSession` + `Export` revalidée à la demande, à l'armement et au claim du helper), le STOP local d'urgence et l'origine enregistrée des annulations sont raccordés et vérifiés par des tests unitaires/Store et l'E2E CLI Docker réel (`owned_native_cli_export_authority_and_replay_e2e`). Le traitement des entrées du relevé de boîte et la porte de lancement sont testés hors ligne. Frontière de confiance opérationnelle : le socket IPC privé (`0600`) authentifie l'UID système effectif du broker et ne transporte pas une seconde preuve humaine par commande ; réserver le compte système du broker, son registre, son socket et ses racines d'export aux processus autorisés à agir pour ses initiateurs, et séparer les comptes OS entre opérateurs mutuellement non fiables. Le rapprochement d'un STOP local avec l'audit central, la reprise après panne physique au redémarrage (G09) et la régression Linux du pair root restent ouverts.

Le choix du profil de démarrage ne sert qu'à une **nouvelle acceptation**. Une opération déjà Accepted, y compris en attente de Review, conserve son binding de lancement accepté lors du replay exact de Submit, de l'approbation et de resume. Changer la sélection du registre ne peut ni l'upgrader ni la downgrader. Les autres paramètres de profil figés, l'exécutable approuvé et son identité doivent toujours correspondre ; une divergence est un refus, pas un nouveau fingerprint. Registre wire2, profil de lancement version1 et bindings/Accepted persistants version2 sont des formats versionnés distincts. Ne pas en déduire qu'un ancien binaire lit les nouveaux jobs ou qu'un rollback est possible pendant que des jobs restent actifs.

## Démarrer le service au premier plan

Renseigner ces variables du shell avec l'installation préparée ci-dessus. Ce sont des arguments de commande, pas des réglages consommés automatiquement depuis l'environnement. En V1, `broker serve` exige un rôle explicite de gardien Full3 (`--enforcer-full3-new <role>` au premier démarrage, `--enforcer-full3-existing <role>` aux redémarrages suivants, ou `--recovery-only` pour la reprise STOP seule) ; le mode `broker serve` non scellé sans option de gardien est refusé.

```sh
AIGUARD_BIN="/absolute/path/to/agentsandbox"
AIGUARD_BROKER_CONFIG="/absolute/private/ai-guard/operator/registry.json"
AIGUARD_BROKER_PROFILE="strict-docker"
AIGUARD_ENFORCER_ROLE="full3-local"

# Premier démarrage (crée un rôle Full3 scellé neuf) :
"$AIGUARD_BIN" broker serve --config "$AIGUARD_BROKER_CONFIG" --enforcer-full3-new "$AIGUARD_ENFORCER_ROLE"

# Redémarrage à froid après un arrêt propre au premier plan (tous les jobs du journal confirmé soldés) :
# choisir un nouveau nom de rôle scellé neuf pour conserver l'historique confirmé et rouvrir les admissions :
"$AIGUARD_BIN" broker serve --config "$AIGUARD_BROKER_CONFIG" --enforcer-full3-new "${AIGUARD_ENFORCER_ROLE}-2"

# Reconnexion à un rôle Full3 scellé déjà actif et supervisé indépendamment
# (une reprise à froid de gardien laisse les nouvelles admissions clôturées jusqu'à réconciliation) :
"$AIGUARD_BIN" broker serve --config "$AIGUARD_BROKER_CONFIG" --enforcer-full3-existing "$AIGUARD_ENFORCER_ROLE"
```

*(Historique / supprimé en V1 : `AIGUARD_RUNNER_FILE` et `broker serve --config "$AIGUARD_BROKER_CONFIG"` sans `--enforcer-full3-new`, `--enforcer-full3-existing` ni `--recovery-only`.)*

`serve` s'exécute au premier plan. Le conserver dans un contexte de contrôle géré délibérément et utiliser un autre terminal de confiance pour les clients. Il acquiert une lease broker, découvre ou démarre explicitement l'enforcer interne d'arrêt depuis le même binaire, restaure les cibles d'arrêt prouvées et publie un endpoint Unix privé. La découverte cliente ne démarre jamais un broker absent. Les enregistrements IPC et sockets sont des données d'implémentation possédées par le service ; ne pas les supprimer, remplacer ou adopter pour réparer un service occupé ou indisponible.

Cette commande n'installe aucune unité systemd ou tâche launchd et ne revendique aucune qualification après logout, reboot, gel vivant ou pour les échéances autonomes. Un endpoint périmé ou une lease occupée n'autorise pas de takeover. Le [contrat de supervision](../../engineering/BROKER_SUPERVISION.md) distingue ces obligations de la commande au premier plan implémentée.

L'authentification IPC privée du gardien appartient à l'état du broker et reste distincte des credentials runner/viewer. Une authentification existante est lue sans réécriture. Si elle manque dans un rôle possédant déjà un état, le démarrage refuse d'en générer une autre. Préserver la racine du rôle, son historique et les sauvegardes privées cohérentes ; récupérer l'authentification originale sous maintenance contrôlée. Effacer l'historique pour obtenir une racine apparemment vide n'est pas une procédure de reprise.

Le candidat Legacy D7 raccorde l'installation réellement neuve sélectionnée par défaut à sa propre factory native prospective, avec le budget S/W configuré. Le même enfant Rust crée exclusivement rôle et lock V1 puis possède le contexte STOP exact avant la RPC Arm. Il ne sélectionne pas Full3. Seul le parent qui a réellement lancé cet enfant garde une provenance Fresh corrélée au natif ; une reconnexion ou un répertoire existant paraissant vide ne la recrée pas. La reprise initiale est sautée seulement si provenance, éléments de contrôle complets et inventaire journal strictement absent/vide concordent. Les rôles existing/cold restent fenced avant scan ; la réouverture métier automatique n'est pas fournie. L'[état de validation source D7](../../engineering/D7_STOP_RECOVERY.fr.md) reste NOT_RUN pour cette nouvelle composition jusqu'à sa revue et ses contrôles Root/Luna distincts. Un vrai Claim/start exige toujours ManagedRuntime/Ready réel et une qualification moteur séparée.

Un ancien daemon vivant sans nouvelle capacité prospective/fence authentifiée refuse les nouvelles RPC Arm et les nouveaux scans de reprise. Ses anciens chemins Status/Slots/Cancel/STOP et owners natifs restent, sans takeover ni migration automatique. Garder rôle et connexion de contrôle originaux, utiliser lorsque disponible le Cancel de l'opération exacte avec UUID de commande stable et examiner preuves de reprise et observations runtime avant de conclure au drain. Une couverture indisponible reste inconnue. Auth/ancres manquantes exigent une restauration contrôlée, ni suppression/rekey ni détour Full3. Ce candidat ne fournit ni drain Legacy automatique, retraite/quota, réouverture du gate froid ni migration qualifiée.

### Planifier la reprise du broker sous un gestionnaire de services

Préparer le plan avec l’exécutable, le registre privé et le rôle Full3 scellé de l’installation. Choisir `systemd` sous Linux ou `launchd` sous macOS. L’exécutable et le registre sont résolus sur cet hôte sous le compte de contrôle effectif.

```sh
"$AIGUARD_BIN" broker service plan --platform "$AIGUARD_SERVICE_PLATFORM" \
  --config "$AIGUARD_BROKER_CONFIG" --enforcer-full3-existing "$AIGUARD_ENFORCER_ROLE"
```

Le JSON sur stdout donne le compte, la racine du registre, les arguments exacts, le fichier d’unité proposé et son diff depuis une base vide. L’état installé reste inconnu. La commande fonctionne en lecture seule. L’installation et l’activation sont des actions opérateur distinctes. Un compte OS introuvable ou un registre dangereux produit un refus. Le fichier systemd laisse l’activation au démarrage à configurer séparément. Le fichier launchd est désactivé par défaut.

Le service proposé dépend d’un rôle Full3 déjà démarré indépendamment, scellé pour la même installation. Au démarrage du service, le broker authentifie le rôle et vérifie son état et sa capacité. La reprise garde les nouvelles admissions fermées même quand le broker publie son endpoint. Le chemin STOP peut lancer un assistant de reprise si l’endpoint d’origine disparaît. Sa durée de vie sous chaque gestionnaire, la reprise automatique après redémarrage de l’hôte et la récupération d’un processus figé restent à qualifier séparément. [Contrat de supervision](../../engineering/BROKER_SUPERVISION.md#installation-et-visibilité)

### Reprendre les arrêts autorisés avec admission fermée

Pour une installation existante qui doit uniquement restaurer ses cibles d'arrêt prouvées, démarrer explicitement le service restreint (passer `--enforcer-role <rôle>` si l'installation a été initialisée avec un rôle Full3 nommé tel que `guard` ; son omission sélectionne le nom par défaut `enforcer`) :

```sh
"$AIGUARD_BIN" broker serve --config "$AIGUARD_BROKER_CONFIG" --recovery-only
# Si initialisé avec un rôle Full3 nommé (ex. --enforcer-full3-new guard) :
"$AIGUARD_BIN" broker serve --config "$AIGUARD_BROKER_CONFIG" --recovery-only --enforcer-role guard
```

Ce mode exige les racines privées, verrous de rôle, authentification IPC et namespaces de découverte existants. Il n'initialise aucune nouvelle installation et ne régénère pas une authentification manquante. Une lease occupée ou un enforcer vivant incompatible reste un refus ; cette commande ne prend jamais le contrôle d'un processus existant et ne l'arrête pas. Préserver son état et utiliser sa connexion prise en charge lorsqu'elle est disponible.

Le service demande explicitement la capacité `StopsOnly` du protocole2. Il restaure uniquement les cibles prouvées par des lecteurs de journal retenus, conserve leur identité de conteneur et leur échéance originales, et retient les annulations durables pour les rejouer après reconnexion. L'admission reste fermée pendant toute la vie de ce service : Submit, approve, resume et export ne peuvent pas obtenir de capacité Full. Status, list, recovery-status et cancel conservent leurs dépendances normales d'authentification et de données ; ce mode ne réactive pas un gateway inactif.

Pour chaque lot de reprise, le broker retient les cibles validées dans sa capacité configurée avant d'attendre leurs confirmations individuelles de contrôle. La disparition du client attendant cette demande ne les efface pas tant que le broker fonctionne. Les cibles indépendantes continuent après l'échec d'une cible ; le résultat signale une couverture partielle. Une confirmation porte sur l'instance du gardien et la révision de cible acquittées à cet instant, pas sur un worker observé arrêté. Après un crash du broker, la reprise exige toujours le journal durable conservé.

Choisir W explicitement avant de démarrer le rôle ; modifier un registre vivant n'installe aucune nouvelle ressource native. Avec S=1/W=2, deux cibles gardent un owner permanent et une cellule distincte reste disponible au rattrapage. Avec S=1/W=1, la seconde cible reçoit de vraies tentatives bornées sans confirmation de couverture active. Surplus, source indisponible/incomplète ou installation native pending restent incomplets. Le status authentifié du transport STOP natif distingue les owners actifs installés des données de découverte retenues et des tentatives revenues ; un appel natif bloqué conserve sa cellule et son snapshot. W=0 ne promet pas de progression de rattrapage pour un surplus. La vue publique journal `recovery-status` reste distincte et ne certifie pas les owners actifs.

Une réservation d'arrêt ou une annulation acceptée ne confirme ni effet runtime ni résultat terminal. Une couverture partielle du journal reste partielle. Le transport de reprise ne prouve pas le drainage d'un ancien démarrage, ne finalise pas un retrait et n'autorise pas un nouveau worker à remplacer une cible ambiguë. Des racines, authentifications, verrous ou sockets manquants ou dangereux nécessitent une récupération contrôlée de ces ancres exactes ; une nouvelle racine ou un nouveau credential ne les remplace pas.

### Transmettre l'audit terminal retenu

Ce chemin d'outbox V4 est distinct du journal fichiers/capture des commandes
directes `run`/`worker-resume`, décrit dans le [guide de reprise locale](../local/README.fr.md#réconcilier-le-worker-enregistré).
La nouvelle route des faits du contrôle ne migre pas ces enregistrements broker
et ne prouve pas que ce service réalise le scan et la reprise du diff du CLI direct.

Le service restreint retente aussi les événements V4 existants
`observer.coverage` et `broker.batch.result` d'un worker dont le terminal est
prouvé. Configurer `runner_token_file` du profil avec son credential runner de
confiance. Chaque essai authentifie ce même client auprès du gateway configuré
et recoupe tenant, namespace, worker/tentative retenus et observation terminale.
Le worker central doit déjà être terminal, son quota libéré et cohérent. Un
contrôle inactif peut servir ces opérations d'audit authentifiées ; cela ne
réactive pas l'exécution.

Le broker transmet les événements retenus avec leurs IDs et contenus d'origine,
puis inscrit uniquement les séquences d'audit exactes reçues. Si le second envoi
échoue ou qu'un arrêt normal est observé après le premier reçu, il soumet le
sous-ensemble obtenu. L'autre événement reste en attente pour un retry borné
ultérieur. Un refus d'identité ou une incohérence terminale laisse les événements
sans ACK. Ce chemin ne fait aucune observation runtime, connexion fournisseur,
exécution, export ou suppression.
La transmission modifie uniquement les ACK de l'outbox locale ; elle ne finalise
pas le résultat géré et ne retire pas son cycle de supervision.

Après une complétion locale ambiguë, le writer vivant conserve l'input exact et
sa réservation logique en quarantaine. Lors d'une itération de reprise suivante,
le service restreint peut confirmer ce même lot scellé et sa cible durable, y
compris ses révisions Cancel ultérieures, sur l'acteur et la lease existants.
Cette confirmation n'écrit aucun checkpoint et n'envoie aucun HTTP. Elle libère
la réservation seulement après réussite de tous les contrôles exacts. Après
confirmation ou échec de confirmation, aucun nouvel essai ne vise cet acteur dans
cette itération ; les autres profils poursuivent leur reprise. Un événement
restant sera examiné lors d'une itération normale ultérieure. La disparition du
waiter n'annule pas le travail accepté ; répéter après réussite ne fournit ni
nouvelle confirmation ni nouvelle libération.

Une tentative non scellée, une cible non prouvée ou un contrôle de métadonnées en
échec reste en quarantaine. Cette confirmation n'implémente pas cette reprise plus
large ; elle bloque les nouvelles préparations d'audit froid tout en conservant
l'annulation ordinaire. La quarantaine reste locale au processus : la fermeture
de l'acteur abandonne son input en mémoire sans prouver une complétion ni fournir
de reprise après la mort du processus. Préserver le journal ; ne pas supprimer
des fichiers partiels ou remplacer sa racine pour contourner un refus.

Lors d'un arrêt normal, le broker ferme les admissions, joint le producteur de
reprise, puis attend tous les owners d'audit retenu déjà acceptés. Il ne les
abandonne pas à l'expiration d'un délai global de drainage. Si l'arrêt commence
après le premier reçu, ce reçu exact est acquitté et le second événement reste en
attente ; le job demeure incomplet pour un retry borné ultérieur. Une erreur
d'owner ou de jointure rend l'arrêt dégradé seulement après le drainage des
autres owners acceptés. Ce comportement est testé en interne sur le même helper
d'arrêt que `serve` ; cela ne qualifie pas SIGTERM, la mort du processus, une
panne physique ou un délai de 10 secondes. Le budget HTTP de 45 secondes et les
budgets writer ne changent pas, et ces contrôles n'établissent aucun SLO de durée.

Le même budget HTTP initial de 45 secondes couvre identité, lecture du worker
et envois. La tâche détachée survit à la disparition de l'observateur de la boucle
tant que le processus et le runtime asynchrone restent vivants ; cela ne garantit
pas une reprise après coupure électrique ou mort du processus. Une erreur writer
n'est pas un ACK. Préserver journal et IDs pour la reprise ; ne pas réinitialiser
sa racine pour forcer un retry. Le [registre de validation](../../engineering/VALIDATION.md)
précise les scénarios logiciels, de panne et runtime réellement exécutés.

### Interpréter une demande auditée de Resume de retraite

Le kind exact `broker.retirement.resume.requested` est une donnée de demande
fermée pour le POST runner existant `/api/v1/control/events`, via
`/control/api/v1/control/events` pour le transport de contrôle. Ni ingestion
ordinaire ni append Store ne l'acceptent, même avec de la place. Son corps
version1 a11 champs bornés : UUID canoniques, génération, digests et échéance
originale. Champ inconnu, attribution invalide ou collision de masquage d'une
liaison refusent. Le credential authentifié choisit toujours le tenant.

L'émetteur HTTP interne exige l'Event original entier inchangé et les métadonnées
formées du StoredEvent ; une séquence positive seule n'est pas un ACK. Il garde
le minimum entre l'échéance originale restante et le budget existant de45 secondes.
Préserver IDs/contenus originaux et reçus après une réponse ambiguë ; un timeout
ne prouve pas l'annulation d'un commit d'audit durable.

Cette tranche Core/HTTP enregistre seulement une demande. Elle ne raccorde pas
un retry de retraite à `broker resume`, ne reconstruit ni original ni timer depuis
JSON, ne confirme pas d'ACK writer local, ne libère ni quota ni start. Fait/reçu
ne donne ni permission, observation runtime, fencing ou reprise froide. Conserver
les procédures status/réconciliation ; aucune nouvelle CLI, service ou credential.

## Soumettre et consulter un job

Sur un profil d'exécution owned V1, exécuter un lancement natif engagé et consulter son journal via `--broker-config` et `--profile` (l'enveloppe IPC v2 ne porte aucun fichier de clé partagée `runner`) :

```sh
AIGUARD_LAUNCH_OP="<committed-launch-operation-uuid>"
"$AIGUARD_BIN" broker execute-launch --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --launch-operation-id "$AIGUARD_LAUNCH_OP"
"$AIGUARD_BIN" broker status --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_LAUNCH_OP"
"$AIGUARD_BIN" broker result --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_LAUNCH_OP"
"$AIGUARD_BIN" broker list --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --limit 20
```

> [!NOTE]
> **Historique (supprimé en V1) :** Les exemples `broker submit --token-file "$AIGUARD_RUNNER_FILE"` ci-dessous reposaient sur les credentials techniques partagés `runner` (`AIGUARD_RUNNER_FILE`) et des profils non-owned, supprimés en V1. Les conserver comme référence historique IPC v1 uniquement ; sur une installation owned V1, provisionner une cible de lancement native et l'exécuter via `broker execute-launch` ci-dessus.

Référence historique pré-V1 `broker submit --token-file` (choisir **une seule fois** un UUID d'opération neuf non nul, le conserver et garder les mêmes entrées lors d'un retry) :

```sh
# Historique (supprimé en V1 — exige le runner_token_file legacy)
AIGUARD_OPERATION="<new-operation-uuid>"
"$AIGUARD_BIN" broker submit --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION" --project "$AIGUARD_PROJECT" --timeout-seconds 30 -- /usr/bin/id
"$AIGUARD_BIN" broker status --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION"
"$AIGUARD_BIN" broker list --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --limit 20
```

Submit accepte soit l'argv manuel après `--`, soit une sélection gérée avec `--client codex|claude-code|auto`. La sélection gérée exige `--prompt` ; ses options facultatives sont `--auth-mode auto|api|subscription`, `--client-profile` et `--model`. Ne pas combiner options gérées et argv manuel. Le registre owned par défaut ci-dessus désactive les clients gérés. Exemple historique pré-V1 `broker submit --token-file` en mode géré :

```sh
# Historique (supprimé en V1 — exige le runner_token_file legacy)
AIGUARD_BROKER_PROFILE="<configured-managed-broker-profile-id>"
AIGUARD_OPERATION="<another-new-operation-uuid>"
"$AIGUARD_BIN" broker submit --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION" --project "$AIGUARD_PROJECT" --timeout-seconds 30 --client claude-code --auth-mode api --client-profile claude-api --model claude-haiku-5-5 --prompt "Report the top-level file names only. Do not modify files, run tests, or start subagents."
```

C'est une autre possibilité de nouveau job, pas un deuxième Submit de l'UUID de l'exemple manuel. Attribuer d'abord un nouvel UUID d'opération. La résolution fournisseur sélectionnée est renvoyée avec Accepted et affichée par la CLI ; un binding accepté n'est pas résolu de nouveau au replay. L'authentification fournisseur reste distincte de l'authentification ai-guard. Ne jamais placer de credential dans un prompt ou l'argv. `--capture-output` est facultatif et exige la permission du profil ; la sortie capturée a ses propres bornes et couverture, sans transcript complet présumé. Cette CLI broker est batch uniquement et n'a pas d'option `--interactive`.

Sans `--operation-id`, la CLI en génère un et affiche `Operation: UUID` avant la requête. Le conserver même après une erreur. Les octets du payload Submit engagent projet, exécution, durée demandée et choix de capture. Le replay exact reprend la même identité d'opération et les mêmes entrées ; un contenu modifié sous cet UUID est un conflit. Une réponse Accepted confirme l'acceptation locale durable, pas Allow, Running, la fin ou une modification de fichier demandée. Rejected est un résultat de préparation enregistré ; examiner ses champs `phase`, `code`, `record_hash` et `replayed`.

Status et list exposent les faits journal/contrôle mis en cache. `accepted`, `reserved_in_process`, `interrupted`, `rejected` et `absent` sont des états locaux de job, pas des états terminaux runtime. Examiner ensemble `last_decision`, `review_request_hash`, `pending_rpc_count`, `worker_state`, `quota_held`, `runtime_status`, `last_observed_at` et `executor_error`. Les faits null ou indisponibles restent inconnus. `executor_task_running: false` ne prouve pas qu'un conteneur est arrêté.

La limite de list va de 1 à 100, par défaut20. Continuer avec `--after <next_after-uuid>` seulement si la réponse renvoie ce curseur. Une page n'est ni un total du tenant ni un snapshot entre pages. Corruption, état incomplet et erreur d'accès ne sont jamais une activité vide.

### Attendre un batch supervisé depuis `run`

Depuis le compte de contrôle natif, publier la sélection d’un profil autorisé du registre privé utilisé par `broker serve`. Choisir un dossier de sélection neuf sous un parent privé existant, hors des racines d’import et d’export des profils du registre. `prepare-client` lie cette sélection au registre et à l’identifiant du profil. Le jeton runner reste dans son fichier privé. La commande peut être exécutée avant de démarrer le broker.

Si une racine de workspace est absente sous le même parent que la sélection, utiliser des noms ASCII distincts à la casse près ou choisir un autre parent privé. Le contrôle peut ainsi distinguer les chemins avant la création du dossier.

```sh
AIGUARD_BROKER_SELECTION="/absolute/private/ai-guard/operator/client-selection"
"$AIGUARD_BIN" broker prepare-client --broker-config "$AIGUARD_BROKER_CONFIG" \
  --profile "$AIGUARD_BROKER_PROFILE" --destination "$AIGUARD_BROKER_SELECTION"
```

Avec le broker actif, `run` soumet un batch et attend le résultat. Le broker détient le job et son échéance. Conserver l’UUID affiché sur la sortie d’erreur ou le fournir avant la soumission pour reprendre après perte d’une réponse.

```sh
"$AIGUARD_BIN" run --broker-selection "$AIGUARD_BROKER_SELECTION" \
  --operation-id "$AIGUARD_OPERATION" --project "$AIGUARD_PROJECT" --timeout 30 \
  -- /usr/bin/id

"$AIGUARD_BIN" broker result --broker-selection "$AIGUARD_BROKER_SELECTION" \
  --operation-id "$AIGUARD_OPERATION"
```

Les autres formes restent disponibles. Avec `--broker-config`, utiliser `--broker-profile` pour `run` et `--profile` pour les commandes `broker`. Avec une racine explicite, utiliser `--broker-root`, `--broker-profile` et `--broker-token-file` pour `run`, ou `--root`, `--profile` et `--token-file` pour `broker`. Choisir une seule forme. Une modification du registre pendant l’attente interrompt la lecture côté CLI. Après vérification, publier une nouvelle sélection dans un dossier neuf, puis relire l’opération avec son UUID d’origine.

Pour rendre la sélection disponible par défaut dans une session du compte de contrôle, définir `AGENTSANDBOX_BROKER_SELECTION` au chemin absolu du dossier publié. `run` et les commandes clientes `broker` utilisent alors ce dossier sans `--broker-selection`. Ce flag prend la priorité sur la variable. Un dossier manquant ou invalide entraîne un refus. Pour utiliser une autre forme de connexion, des options d’exécution directe ou le mode interactif, retirer d’abord cette variable de la session.

Omettre `--timeout` pour utiliser la limite du profil. `--broker-wait-seconds` borne l’attente du CLI indépendamment, avec 600 secondes par défaut. Ctrl-C demande l’annulation de la même opération. Un second Ctrl-C termine l’attente après accusé de réception. Après perte du client ou de sa réponse, relire `broker result` avec le même UUID. Un résultat terminal exige des observations et accusés durables de sortie, de scan du workspace et de nettoyage. `pending` et `ambiguous` gardent visibles les états incomplets. Cette entrée concerne le batch. La sélection du broker exclut les options explicites de moteur local, gateway, politique et mode interactif.

Si le broker a accepté l’opération et répond `Unavailable` à la lecture de son résultat, le CLI relit ce même UUID pendant la durée d’attente restante. L’accusé d’annulation éventuel reste acquis.

## Approuver, annuler et reprendre avec des identités stables

Chaque mutation vise l'opération d'origine. Attribuer un `--command-id` neuf non nul distinct à chaque commande cancel, export, approve ou resume délibérée. Le conserver avant envoi ; après une réponse perdue, réessayer cette même commande avec le même UUID et contenu. Ne pas réutiliser un UUID de commande pour une autre commande ou destination. S'il est omis, la CLI génère et affiche `Command: UUID` ; garder cette valeur pour la reprise.

Sur un profil d'exécution owned V1, utiliser `--broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE"` (ou `--broker-selection`) sans `--token-file`. Pour le STOP local d'urgence et la lecture du statut :

```sh
AIGUARD_CANCEL="<new-cancel-command-uuid>"
"$AIGUARD_BIN" broker cancel --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_OPERATION" --command-id "$AIGUARD_CANCEL"
"$AIGUARD_BIN" broker status --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_OPERATION"
```

> [!NOTE]
> **Historique (supprimé en V1) :** Les formes `--root ... --token-file "$AIGUARD_RUNNER_FILE"` pour `broker approve`, `broker recovery-status`, `broker recovery-inventory`, `broker recovery-relay-status`, `broker recovery-start-status` et `broker resume` ci-dessous utilisaient des clés techniques partagées `runner` (`AIGUARD_RUNNER_FILE`), supprimées en V1. Sur une installation owned V1, utiliser `--broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE"` (enveloppe v2) ; `approve` et `resume` owned restent refusés jusqu'à livraison de leurs tranches natives.

Pour la revue historique pré-V1 avec jeton runner, examiner la demande exacte en attente et sa décision, puis utiliser le `review_request_hash` complet de status :

```sh
# Historique (supprimé en V1 — exige le runner_token_file legacy)
AIGUARD_APPROVAL="<new-approval-command-uuid>"
AIGUARD_REVIEW_HASH="<exact-outstanding-review-request-hash>"
"$AIGUARD_BIN" broker approve --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION" --command-id "$AIGUARD_APPROVAL" --request-hash "$AIGUARD_REVIEW_HASH"
```

Annulation et `recovery-status` historiques pré-V1 avec `--token-file "$AIGUARD_RUNNER_FILE"` :

```sh
# Historique (supprimé en V1 — exige le runner_token_file legacy)
AIGUARD_CANCEL="<new-cancel-command-uuid>"
"$AIGUARD_BIN" broker cancel --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION" --command-id "$AIGUARD_CANCEL"
"$AIGUARD_BIN" broker recovery-status --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION"
"$AIGUARD_BIN" broker status --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION"
```

Un ACK d'annulation n'est ni une observation terminale runtime ni une preuve de libération de quota ou d'absence d'un start encore en vol. Si l'ACK est perdu ou si la réponse est `needs_reconciliation`, conserver la même identité cancel. Une annulation durable peut exister malgré une réponse en erreur. Elle ne peut pas être annulée pour redémarrer le worker.

`recovery-status` lit les métadonnées confirmées du journal même si le chargement métier complet est indisponible. Sa `source` est `confirmed_journal` et sa `runtime_evidence` est `not_queried` : il **n'inspecte pas le moteur**. `journal_mode: "stop_only"`, `incomplete`, `reconciliation_required`, les Arms pending et les échéances originales décrivent les preuves retenues, pas de nouvelles observations ou une permission d'exécution. Des champs ou cibles absents n'établissent pas leur absence du runtime.

Si l'UUID de l'opération a été perdu, découvrir les jobs acceptés dans le profil authentifié :

```sh
# Historique (supprimé en V1 — exige le runner_token_file legacy)
"$AIGUARD_BIN" broker recovery-inventory --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --limit 20
```

La découverte à froid exige un broker existant explicitement démarré avec `broker serve --config "$AIGUARD_BROKER_CONFIG" --recovery-only`. Un service normal dont le profil n'est pas encore ouvert répond `needs_reconciliation` sans ouvrir ce journal ni changer son admission. Une queue Full/STOP déjà retenue se lit sur place. Ne pas lancer de second propriétaire ni remplacer sa racine pour contourner un verrou. Le mode récupération conserve l'admission fermée ; cette commande ne démarre ni ne reprend de worker.

Si le répertoire des journaux, le profil ou le namespace du journal requis est absent, les lectures de récupération et demandes d'annulation valides répondent `needs_reconciliation`. Ce n'est pas un inventaire vide et cela ne prouve pas l'absence de worker. Vérifier l'installation sélectionnée et préserver son journal original, son propriétaire et ses sauvegardes cohérentes ; ne pas initialiser un journal de remplacement pour effacer l'erreur. Les UUID nuls ou bornes de pagination invalides répondent toujours `invalid_input` après authentification ; une trame malformée peut être refusée avant authentification. Une opération valide mais inconnue dans un journal existant conserve son refus actuel.

La réponse contient les UUID et têtes confirmés des jobs acceptés, sans activité runtime, contenu métier ou total de workers. Utiliser un `operation_id` retourné avec `recovery-status` ci-dessus. La pagination accepte `--limit` de 1 à 100 et un UUID `--after` facultatif ; poursuivre seulement avec le `next_after` retourné. Un scan partiel fournit des problèmes explicites et aucune garantie de continuation ; des données absentes ne prouvent pas l'inactivité du runtime. La perte d'une ancre commune du journal refuse la lecture. Le scan peut encore lire jusqu'aux bornes configurées du journal ; une petite page ne garantit pas une faible latence. Un seul inventaire est en file ou en cours par writer retenu, même après timeout du demandeur. Cela ne préempte pas un scan en cours et ne réserve pas de place aux annulations.

Avec un journal STOP retenu, lire l’assignation conservée du relais pour le job et le profil broker authentifié.

```sh
# Historique (supprimé en V1 — exige le runner_token_file legacy)
"$AIGUARD_BIN" broker recovery-relay-status --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION"
```

L’état `confirmed_retained_assignment` fournit l’identifiant de l’Arm worker d’origine, la révision source et son empreinte confirmée dans le journal du job. La lecture décrit les métadonnées durables. Consulter le motif indiqué si l’état est `unknown` ou si le broker demande une réconciliation.

Pour le START d’origine d’un worker dans un journal STOP retenu, lire les
faits confirmés de l’opération.

```sh
# Historique (supprimé en V1 — exige le runner_token_file legacy)
"$AIGUARD_BIN" broker recovery-start-status --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION"
```

`proof.state: confirmed_journal` identifie l’Arm Worker, le claim exact
acquitté avant STOP et la commande STOP. La réponse précise l’état
`start_issued` ou `running` et le quota retenu à la tête indiquée.
`proof.state: unknown` laisse ces faits non confirmés. Le résultat natif
du START reste `unknown`. La commande consulte le journal en lecture
seule et ne donne aucun droit de reprise ni de libération du quota.

Si le lecteur STOP du journal n’est pas retenu, la commande renvoie
`needs_reconciliation`. En mode récupération seule, `recovery-status`
peut ouvrir le journal existant avant la lecture des faits du START.

Pour une réconciliation explicite du même job accepté, quand contrôle et runtime requis sont disponibles :

```sh
# Historique (supprimé en V1 — exige le runner_token_file legacy)
AIGUARD_RESUME="<new-resume-command-uuid>"
"$AIGUARD_BIN" broker resume --root "$AIGUARD_BROKER_ROOT" --profile "$AIGUARD_BROKER_PROFILE" --token-file "$AIGUARD_RUNNER_FILE" --operation-id "$AIGUARD_OPERATION" --command-id "$AIGUARD_RESUME"
```

Resume conserve intention acceptée, credentials, autorité runtime, échéances originales et claims consommés. Il ne donne ni autre start ni renouvellement de durée. Une capacité source fraîche n'est admise que par les contrôles produit de source figée pour l'étape pré-managed concernée ; ne pas modifier source, binding ou checkpoint pour les faire passer. Une dépendance indisponible, un runtime ambigu ou une réconciliation refusée reste une erreur explicite.

Après une annulation durable, la réconciliation d'un worker précédemment Running ou Stopping utilise uniquement son autorité runtime retenue et son identifiant de conteneur immuable. Une observation terminale complète doit correspondre à l'ownership conservé, à la configuration, aux limites de ressources et au démarrage observé centralement. Seule la transaction centrale durable enregistrant Terminal libère le quota d'allocation. Le relevé reste non facturable ; répéter la réconciliation n'ajoute pas d'allocation. Une observation indisponible, encore active ou divergente conserve le quota et signale une erreur de réconciliation.

Cette observation n'émet aucun nouveau start, helper, cleanup ou retrait du gardien, et ne renouvelle aucune échéance. Consulter `status` après l'accusé de commande : accepter Resume n'est pas un résultat terminal. Resume exige toujours le contrôle compatible actif et les prérequis Full indiqués plus haut ; `--recovery-only` ne l'active pas et ne réactive pas un contrôle inactif.

Le code couvre Running et Stopping ; les essais ciblés portent actuellement sur Running uniquement, avec des observations runtime synthétiques. Le budget courant de réponse du Writer du broker est de 60 secondes (`WRITER_TIMEOUT`), aligné sur le délai IPC ; les mesures historiques de reprise à chaud avaient été conduites sous l'ancienne constante de 10 secondes. Une erreur ou une perte d'accusé peut suivre une transition terminale durable : examiner `status` avant de conclure à l'échec ou de réessayer. Ces résultats ne fournissent pas de reprise froide d'un contrôle inactif. Voir le [périmètre de validation](../../engineering/TEST_STRATEGY.md#réconciliation-après-cancel--sélection-logicielle-warm).

## Exporter vers une destination neuve

Après examen des décisions, résultats observés et changements, demander un export audité du job accepté. Le répertoire parent doit déjà exister sous une racine d'export permise ; la destination doit être **neuve**, hors du projet source et du stockage privé du contrôle. L'original n'est jamais réécrit automatiquement.

Sur un profil d'exécution owned V1, s'authentifier via `--broker-config` et `--profile` (sans `--token-file`) :

```sh
AIGUARD_EXPORT_COMMAND="<new-export-command-uuid>"
AIGUARD_EXPORT="/absolute/data/exports/new-reviewed-result"
"$AIGUARD_BIN" broker export --broker-config "$AIGUARD_BROKER_CONFIG" --profile "$AIGUARD_BROKER_PROFILE" --operation-id "$AIGUARD_OPERATION" --command-id "$AIGUARD_EXPORT_COMMAND" --destination "$AIGUARD_EXPORT"
```

*(Historique / supprimé en V1 : `broker export --root "$AIGUARD_BROKER_ROOT" --profile ... --token-file "$AIGUARD_RUNNER_FILE" ...`.)*

Conserver ensemble l'UUID de commande et la destination exacte. Un export acquitté renvoie son identité de requête, le digest du manifeste et le nombre de fichiers. Relire le contenu exporté et le diff avant d'appliquer des changements au projet. Après erreur ou ACK perdu, une destination peut avoir déjà été publiée : la préserver, examiner status et ne réessayer que la même requête. Un arbre existant inconnu ne peut pas être adopté comme export terminé. Choisir une autre destination neuve seulement comme export délibéré distinct avec une nouvelle identité de commande, après résolution du résultat précédent.

Un export explicite après annulation exige son propre grant audité ultérieur et tous les prérequis d'export ; cancel ne l'autorise pas implicitement. Un grant ou ACK ne donne pas de permission pour redémarrer le worker. Liens, traversées, identité du parent modifiée, permissions dangereuses et preuves indisponibles causent un refus plutôt qu'un succès partiel caché en diff vide.

La [politique d'export du workspace](../local/README.fr.md#examiner-et-exporter-les-changements) s'applique aussi ici : métadonnées bloquées omises, structure de répertoire Git refusée avant publication et fichiers réguliers publiés en `0644`. L'accusé IPC V1 conserve ses champs de requête/digest/nombre de fichiers pour rester lisible par un ancien client V1. Le compteur d'omissions est enregistré séparément dans l'événement descriptif d'audit `workspace.export.policy`, corrélé par `request_id` et `manifest_digest` ; `omitted_entries` compte les headers explicites de l'archive, répertoires inclus. Un ancien export sans cet événement conserve un compteur inconnu. Préserver la requête d'export originale si une erreur d'audit après publication laisse le résultat incertain. Des fichiers d'outils comme `.cargo/config.toml` peuvent rester présents : examiner toujours le contenu avant ouverture ou exécution.

## Diagnostiquer les erreurs et préserver les preuves de reprise

La CLI affiche les réponses JSON et sort en erreur pour `error` et `rejected`. Les erreurs de transport distinguent une requête non envoyée d'un résultat inconnu ou d'une réponse indisponible. Préserver les identités opération/commande avant retry ; un exit client non nul ne prouve pas l'absence de mutation durable.

Le client HTTP de contrôle du runner désactive les réessais implicites, les
redirections et la découverte de proxy. Sa connexion est limitée à 3 secondes
et chaque requête à 15 secondes. Une réponse perdue peut suivre une mutation
engagée : examiner l'état durable et rejouer seulement la même identité
d'opération admissible. Ces limites ne redémarrent rien automatiquement,
ne prolongent aucune échéance worker et ne réactivent pas le contrôle.

Le runner direct (`run` / `worker-resume`) possède un **moniteur de lecture**
distinct après les accusés Running et `command.started`. Interruption de
connexion typée, timeout de transport borné et HTTP 429 peuvent être réessayés
pendant au plus **60 secondes depuis le début de la première requête défaillante,
timeout inclus**. L'échéance d'exécution initiale prime ; réessais et `Retry-After`
ne la renouvellent pas. La visibilité reste dégradée/inconnue. Erreurs
d'authentification, d'identité, de révision, de format et d'audit obligatoire,
y compris un HTTP 503 non classé, demandent encore l'arrêt ciblé immédiat.
La reprise exige la réponse courante complète du même worker/tentative, sans
recul de révision, puis son enregistrement durable. Le callback d'audit du
démarrage est exclu.
Avant le premier GET, la création durable de l'epoch possède sa propre **borne
d'armement de 15 secondes**, prise avant de lancer le writer et limitée par
l'échéance initiale. Son expiration demande l'arrêt, sans nouvelle fenêtre de
60 secondes.

L'epoch privée de ce moniteur reste ouverte jusqu'à la fin d'exécution et la
confirmation de ses écritures ; une clôture en attente ne retient pas la
finalisation. Une écriture interrompue conserve son identité exacte et n'est
pas supposée annulée. Le journal séparé est borné à 64 intervalles et 128 Kio
d'octets bruts avant décodage, espaces compris ; refus d'écriture ou de capacité
demande l'arrêt. Le préserver. Un redémarrage
avec epoch ouverte, absente ou invérifiable ne donne pas une nouvelle fenêtre,
même après un dernier poll sain. Pour une session directe déjà active,
`worker-resume` vérifie d'abord tenant/origin, worker/tentative, verrou, CID
conservé et binding runtime inchangé dans les preuves privées, puis demande
l'arrêt de cette seule instance sans attendre la santé du gateway. Aucun
nouveau start, adoption ou quota libéré n'en découle. Répéter la même reprise
une fois le gateway disponible pour réconcilier terminal et comptage ; un
arrêt non confirmé reste inconnu. Le remplacement explicitement demandé d'une
invocation historique conserve le parcours d'adoption authentifié existant pour
un candidat valide : gateway disponible, même moteur et audit durable de
l'adoption restent requis avant l'arrêt du CID conservé. Le port d'arrêt local
ne peut ni adopter ni transformer un conflit d'identité, de fichier non sûr ou
de moteur en permission. Ces règles ne réduisent pas l'authentification
des RPC broker et ne qualifient ni le gardien indépendant ni les garanties
d'arrêt d'un moteur réel. Voir le
[contrat opérateur](../../operations.md#suivi-de-lecture-après-démarrage-acquitté).

| Code ou symptôme | Sens et prochaine action |
|---|---|
| `unauthorized` | Le credential présenté n'est pas authentifié. Vérifier référence de fichier privé et gateway/profil choisi sans exposer le contenu. |
| `forbidden` | Rôle, tenant, namespace ou ressource permise ne correspond pas. Corriger le périmètre autorisé de l'installation ; modifier le registre ne donne pas d'appartenance. |
| `incompatible_control` | Schéma/protocole incompatible, ou exécution fraîche exigeant un contrôle actif. Suivre le prérequis contrôle et conserver les bases existantes. |
| `unavailable` | Une dépendance requise ou un service est indisponible. Rétablir la même dépendance et consulter l'opération d'origine. |
| `busy` | Une ressource bornée du service, writer ou job est occupée. Examiner puis réessayer la même requête ; ne pas créer de doublons pour contourner la capacité. |
| `invalid_input` | Vérifier options, IDs, configuration du profil, chemins et bornes demandées. Un nouveau sens exige une nouvelle identité, pas un contenu changé sous l'existante. |
| `conflict` | Une identité, entrée immuable, autorité ou révision diffère. Comparer la requête enregistrée ; préserver les preuves et le refus. |
| `interrupted` | La préparation n'est pas terminée. Consulter l'opération d'origine ; une réservation interrompue n'autorise ni second ticket ni start. |
| `limit_exceeded` | La capacité configurée ou les bornes du journal durable sont épuisées. Examiner travaux retenus et capacité approuvée ; ne pas effacer de preuves pour libérer de l'espace. |
| `needs_reconciliation` | L'opération ne peut pas établir sûrement l'étape suivante. Utiliser status et recovery-status, puis le même resume/cancel explicite lorsqu'il est admissible. L'inconnu reste inconnu. |
| `not_found` | `execute-launch` owned seulement : le plan de contrôle ne connaît pas ce lancement pour ce broker. Vérifier l'identité du lancement et le broker désigné ; rien n'a été réservé. |
| Broker absent ou découverte dangereuse | Démarrer `broker serve` explicitement seulement après vérification de l'installation et du propriétaire existant. Les clients ne le démarrent pas automatiquement. Préserver leases, endpoints et état. |

La source de ces réponses et champs fermés est [le protocole IPC](../../../src/broker/service/protocol.rs) ; les options implémentées sont dans [la CLI](../../../src/broker_cli.rs) et les champs du registre dans [son parseur](../../../src/broker/service/profile.rs). Les fichiers internes du journal peuvent contenir credentials et contenu privé. Ni signalement public d'erreur ni export de preuves ne doit inclure registre brut, bindings, tokens, contenu de bases ou sorties non relues.

## Arrêter, redémarrer et maintenir l'installation

Demander l'annulation des jobs concernés, puis vérifier leur état durable et observé avant d'arrêter les services de contrôle. Quand une observation manque, conserver son incertitude et l'état d'enforcement. Ne pas assimiler sortie client, Created, absence runtime, timeout, `kill` ou `rm` au fencing d'un start en vol. Ne pas terminer/désarmer un enforcer retenu, réarmer un start consommé, supprimer ses fichiers de découverte, retirer des volumes ou effacer des preuves pour obtenir un état propre.

Le broker au premier plan traite SIGINT/SIGTERM en fermant les admissions et en invalidant ses générations de start ; son enforcer distinct conserve les cibles déjà armées et leurs échéances originales. Ce n'est pas une procédure générale de nettoyage ou de désarmement. Redémarrer le broker au premier plan avec les mêmes binaire/configuration/racine et un contrôle compatible seulement après investigation du précédent propriétaire. La restriction de contrôle actif ci-dessus reste applicable après redémarrage du gateway.

L'arrêt normal attend aussi chaque tâche batch Full acceptée avant de relâcher
la lease broker. Une tâche terminée peut encore signaler `needs_reconciliation`
ou laisser des événements d'audit en attente ; sa fin ne prouve pas l'arrêt
d'un runtime. Une opération déjà en cours peut prolonger l'arrêt jusqu'au retour
de sa tâche. Aucun délai global d'abandon ni durée maximale d'arrêt qualifiée
n'est fourni. Conserver le processus de contrôle vivant et sa lease pendant
cette attente. Le helper d'arrêt interne ne qualifie ni un vrai SIGTERM, ni la
mort du processus, ni le fencing d'un démarrage ambigu.

Préserver ensemble registre privé, identité d'installation, journal broker, enregistrements d'entrées d'export, configuration et bindings de credentials, bases gateway et sauvegardes cohérentes, autorités runtime retenues et volumes worker. La sauvegarde/restauration doit tenir compte du WAL SQLite, de la confidentialité et de l'autorité des claims en cours. Restaurer d'anciens fichiers ne restaure pas une permission d'exécution fraîche. Ce guide n'établit ni rétention automatique ni rollback sûr ; suivre [l'exploitation](../../operations.md) et le [contrat journal/reprise](../../engineering/BROKER_JOURNAL.md) pour les frontières applicables.

Le produit complet exige aussi réactivation sûre du contrôle, cycle de vie géré par l'OS, fencing des starts ambigus, continuité du terminal et qualification réelle des plateformes/pannes. Leur état courant et les preuves requises restent dans [engineering](../../engineering/PRODUCTION_READINESS.md), avec [le contrat de supervision](../../engineering/BROKER_SUPERVISION.md). Ne pas remplacer ces résultats par les commandes au premier plan ou un exemple de configuration.
