# Création de session et intervention — contrat produit obligatoire

Accord du mainteneur du 15 novembre 2026. **Cible à implémenter et qualifier ; aucune disponibilité annoncée.** [English version](SESSION_CONTROL.md). Ce contrat complète [identité et SSO](../sso.md), [interface](../ui.md) et le [contrat d'architecture](ARCHITECTURE_CONTRACT.md).

## Un parcours utilisateur cohérent

Le dashboard authentifié doit permettre à un utilisateur autorisé de créer une session IA, puis d'envoyer une courte consigne à cette même session. Identité locale nominative et OIDC facultatif suivent les mêmes règles d'autorisation serveur et d'attribution. Les deux parcours forment un seul lot, une branche et un worktree, avec code et guides EN/FR. Le coordinateur unique garde composition, tests, intégration, push et fermeture ; un agent délégué peut réaliser le code et les guides ([coordination du 29 novembre](DECISIONS.md#29-novembre-2026--complément-de-coordination)).

La création choisit une cible projet/source opaque configurée par le contrôle de confiance, un agent/mode d'authentification permis et une tâche initiale. Le serveur résout et présente fournisseur, abonnement/API/interne, modèle, permissions, ressources et couverture réseau effectifs. Le navigateur ne fournit aucun chemin hôte libre, socket moteur, image, argv, environnement ou credential arbitraire. Un abonnement sélectionné ne devient jamais silencieusement un appel API payant.

La préparation reste retenue : elle ne démarre pas l'agent et ne consomme pas de claim de démarrage. Le lancement engage l'intention préparée exacte après autorisation actuelle, quota, politique et audit durable. Un changement de source/configuration périme la préparation. Une réponse perdue se réconcilie avec la même opération, pas un second Submit. Acceptation, ordre de start et running observé par le runtime sont des faits distincts.

## Autorité et attribution

L'identité authentifiée détermine le tenant. Exiger `LaunchSession`, `SendSessionMessage` et `StopSession` explicites et distincts, ainsi que les ACL de ressource. Lecture/contenu/visibilité administrative, appartenance au tenant et ApproveLaunch ne donnent implicitement aucun de ces droits. Révalider membership, plafond OIDC, révocation et périmètre juste avant l'effet. Le serveur crée réellement le grant nominatif de session via le producteur vérifié existant ; owner/principal dans le JSON du navigateur ne prouvent jamais une identité.

Distinguer initiateur, acteur broker effectif et causalité. Une consigne normale n'approuve aucune action, ne prolonge pas de lease, ne change pas de politique, ne lève pas un refus et ne contourne pas une review obligatoire. Aucun credential technique partagé : `runner` et `viewer` sont retirés du produit ; aucun jeton SSO humain dans le worker. Le navigateur conserve seulement son bearer humain en mémoire selon le contrat SSO. Les profils de lecture possédés et leurs contrats fermés de routes/formats restent fermés ; profils de mutation et provisionnement doivent être explicites, sauvegardés et coordonnés avec l'intégrateur. La V1 installe le format du store à sa création, sans migration ([décision du 28 novembre](DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1)).

### Arrêter une session

`StopSession` est accordée par défaut à l'initiateur de la session et peut être attribuée par un administrateur du tenant. Rust l'applique avec la même revalidation que les autres capacités juste avant l'effet, et l'audit la trace. `StopSession` passe par son événement d'audit et ne relève pas de l'exception de retrait d'accès : avec un audit indisponible, la requête répond HTTP 503 `audit_unavailable`, sans effet, et le repli est l'arrêt local d'urgence ci-dessous ([suite du 29 novembre](DECISIONS.md#29-novembre-2026--gouvernance-des-agents-simplifiée)). Lecture, contenu, administration, appartenance au tenant et ApproveLaunch ne la donnent pas implicitement. L'arrêt reste prioritaire sur une consigne en attente.

Seule exception à l'identité nominative, l'**arrêt local d'urgence** passe par l'IPC privé du broker. Il est réservé à l'utilisateur OS du broker lorsque le gateway est indisponible. Il inscrit `CancelRequested` au journal du broker avec l'attribution `trusted_control_local` (`declared`), rapprochée de l'audit central au retour du gateway. Il ne permet que l'arrêt : jamais de démarrage, d'export ni d'approbation. [Décision du 29 novembre](DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)

### Résoudre le plan Legacy confirmé

Ce plan est aujourd'hui résolu sur le chemin Legacy, qui sort du produit ([décision du 29 novembre](DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)). La capacité est reconstruite en natif owned et testée avant le retrait de sa tranche ; aucun nouveau code ne vise ce chemin. Les paragraphes suivants décrivent le chemin existant.

Sur une source SQLite Legacy avec la préparation de session activée, le broker lié à la confirmation lit le plan sur le transport privé de contrôle, via `GET /control/api/v1/control/session-confirmations/{binding_ref}`. Le gateway revérifie l’identité workload du broker, son grant, la révision de la cible et le droit de lancement courant de l’initiateur. La réponse contient les identifiants d’opération et de session, les références de cible et de profil, le namespace de contrôle, l’empreinte attendue du plan avec l’identifiant de session assigné et l’échéance de l’initiateur.

La réponse prépare la comparaison côté broker. L’admission résout la même confirmation durable et revérifie l’autorisation dans la transaction qui inscrit le grant, la réservation et l’audit. Les anciennes confirmations V1 permettent à l’initiateur autorisé de rejouer le reçu d’origine.

Le même préfixe privé expose `GET …/{binding_ref}/launch-spec` pour le LaunchSpec exact et `POST …/{binding_ref}/initial-decision` avec un corps vide pour la décision Initial. Le matériel V2 inclut l’empreinte opaque de la source liée à la révision de cible auditée. Le gateway dérive la demande du lancement confirmé et garde le reçu sous l’identité broker. Une nouvelle décision renvoie HTTP 201, le rejeu du reçu renvoie HTTP 200. Cette étape consigne aussi les décisions de revue et de refus.

Le transport nominatif emploie une requête distincte pour l’admission qui réserve le quota. Le Writer consigne la requête exacte et l’archive scellée avant le premier envoi. STOP et le premier poll du transport partagent la garde de génération. Le broker peut rapprocher le même reçu après une perte de réponse ou après STOP. Le parcours applicatif doit encore appeler ce transport et piloter l’exécution nominative.

`POST …/{binding_ref}/admission/cancel-reserved` clôt une réservation intacte sous la même identité broker. La demande lie le reçu d’admission initial, le namespace, le worker, la tentative et sa révision à une opération d’annulation stable. Le broker doit d’abord établir qu’aucun travail runtime n’a commencé. Le Store vérifie le prédécesseur exact et consigne l’annulation et la libération du quota dans la même transaction, y compris après révocation de l’initiateur. Rejouer la même annulation retrouve le reçu durable. Le parcours STOP du broker doit encore produire cette demande.

## Un vrai canal de conversation

[Étude des protocoles et oracles de recette](evidence/2026-11-25/provider-conversation.fr.md).

Créer au lancement un binding de conversation retenu, lié à tenant/source, session, broker/incarnation, worker/tentative, instance runtime, epoch d'entrée, fournisseur/protocole et expiration. Une association de log provider-session déclarée ou un UUID libre ne suffit pas. Un redémarrage/changement de tentative/propriétaire ne redirige jamais silencieusement un message.

Utiliser les protocoles bidirectionnels documentés Codex/Claude dans un mode conversation résolu séparément. Les anciennes sessions batch et TTY restent explicitement incompatibles avec l'entrée, sauf preuve d'un vrai canal retenu. Ni injection de terminal ni commande exécutée pour simuler une entrée conversation. Conserver les quatre combinaisons fournisseur/authentification requises et les qualifier séparément.

Conserver le réseau None d'execution17 et la [direction d'egress contrôlé Rust approuvée](EGRESS_CONTROL.md). Un adaptateur conversation n'ouvre pas Bridge, ne relâche pas un ancien preset et ne revient jamais au Legacy. Réutiliser les vraies capacités d'egress/identité/fencing du broker ; les prérequis manquants restent explicites sans réduire la cible à un formulaire définitivement désactivé.

## Arrêter une session native

`POST /api/v1/human/owned/sessions/{session_id}/stop` avec `{"version":1,"operation_id":"<uuid>"}` demande l'unique STOP d'une session native. Seuls deux appelants peuvent l'arrêter, revalidés en Rust dans la transaction, dans le tenant et l'organisation du grant de session : le propriétaire du grant, c'est-à-dire l'initiateur, ou un détenteur de `stop_session` disposant d'un partage `metadata` sur ce grant. Aucune permission de ressource nommée Stop n'existe. Tout autre appelant, un autre tenant et une session absente reçoivent le même `404 not_found` : la route ne révèle aucune session.

Une session a un seul STOP. Son événement d'audit (`control.session_stop.requested`) porte un identifiant lié à la session et enregistre l'appelant, l'appartenance, l'organisation et la base (`owner` ou `stop_session`). Une demande ultérieure, sous n'importe quel identifiant d'opération, rend ce reçu engagé avec `replayed:true` à un appelant toujours autorisé ; le premier initiateur reste enregistré. Le STOP ferme le lancement : son matériau et son entrée d'inbox ne sont plus servis, si bien qu'un STOP avant démarrage ne réserve rien. Il ferme aussi la conversation : un SendSessionMessage ultérieur répond `409 session_closed` sans aucun événement, et un message mis en file avant le STOP n'est jamais émis. Le broker désigné lit le STOP par le membre borné `StopInbox` de son profil d'exécution et enregistre sa propre annulation durable avant de la remettre au gardien Full3.

Un STOP par le gateway n'est pas une action de retrait d'accès au sens de l'exception d'audit : son canal d'effet est son événement d'audit. Si cet événement ne peut pas être ajouté, la route répond `503 audit_unavailable` et rien n'est demandé. Le repli documenté est alors le STOP local d'urgence du broker : une annulation par l'IPC privé du broker, admise seulement pour l'utilisateur système du broker sur un profil owned, attribuée `trusted_control_local` (déclarée) dans le journal du job, avec l'utilisateur système du broker, et rapprochée de l'audit central au retour du gateway. Un STOP lu dans la StopInbox est enregistré avec l'origine `human_stop` et son opération de STOP ; une commande répétée sous une autre origine est un conflit.

**État actuel :** le STOP du gateway, sa validation au rejeu, le membre `StopInbox`, le relevé du broker et le STOP local d'urgence existent avec des tests hors ligne. Les tests couvrent un lancement jamais accepté, pas l'annulation d'un job accepté : elle exige le gardien Full3. L'arrêt d'un worker en cours sur un vrai runtime, le refus d'un pair étranger par l'écoute privée et le rapprochement d'un STOP local avec l'audit central sont `NOT_RUN`.

## Durabilité, bornes et statuts fidèles

Utiliser des clés d'idempotence stables. Même opération et contenu canonique : résultat retenu seulement si l'appelant reste autorisé ; contenu différent : conflit. Queue, attribution nominative et audit obligatoire sont durables avant le start ou le premier octet d'une consigne. Audit indisponible : aucun effet. Préserver isolation tenant, limites session/principal/tenant, rétention et échéances sans consommer les réserves nécessaires à l'arrêt des workers.

Les corps sont des données métier du tenant protégées par les droits de contenu ; l'audit trace métadonnées et reçus sans dupliquer le texte. Appliquer le masquage existant avant persistance/affichage sans changer silencieusement l'instruction. Si la politique de masquage approuvée ne permet pas d'en préserver le sens, refuser avec un motif fixe avant enqueue. Aucun texte brut dans URL, argv, logs techniques ou erreurs.

En attente signifie enregistré durablement ; transmis signifie frame complet écrit sur le canal exact possédé ; acquitté exige une réponse officielle exactement corrélée. Aucun de ces états ne prouve que la consigne a été exécutée. Distinguer incompatible, refusé, expiré, déconnecté et livraison inconnue. Après émission possible sans acquittement réconciliable, conserver l'incertitude et ne pas renvoyer automatiquement. Stop, annulation, révocation et échéance initiale restent prioritaires ; une consigne ne redémarre pas le worker et ne réinitialise pas quota/durée.

## Interface et preuves de fin

Livrer Nouvelle session et Envoyer une consigne dans les vraies vues nominatives, pilotées par les capacités Rust. Conserver direction éditoriale OVPT, deux thèmes, clavier/focus, adaptation écran, destination et provenance explicites. Empêcher doubles activations et réponses tardives repeuplant un contexte révoqué. Annuler fetch ne supprime pas une opération déjà admise côté serveur. Les lecteurs restent en lecture seule.

Livrer implémentation Rust/TypeScript utilisable, API typées, configurations, format de stockage installé à la création et guides opérateur EN/FR alignés. Vérifier vrais Store/API/broker et stdio contrôlé, autorisations entre tenants et au sein d'un tenant, idempotence, audit plein, réponses perdues, courses stop/révocation, `StopSession`, arrêt local d'urgence et purge du contexte. Qualifier ensuite runtimes réels et parcours fournisseur/authentification avec des appels utiles, bornés et économes. Fixtures et revues source ne qualifient ni réception CLI, ni workers, OIDC ou production. Suivre prérequis ouverts et preuves dans les registres d'ingénierie existants.
