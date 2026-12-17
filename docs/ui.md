# Interface de supervision

Ce document est la référence pour l'identité visuelle et les vues du dashboard. Le [périmètre livré](#périmètre-livré) repose uniquement sur le dashboard nominatif local/OIDC (profil de sources possédées) ; l'ancienne consultation technique par jeton `viewer` a été retirée le 29 novembre 2026 (lot D-6). La [supervision unifiée nominative](#supervision-unifiée-nominative--candidat-du-10-novembre-2026) réunit les registres possédés et ressources autorisées. Les [vues utilisateur et administration unifiée à 360°](#vues-utilisateur-et-administration-unifiée--cible-à-livrer) restent une cible obligatoire à compléter et qualifier. Le [contrat d'identité et de configuration](sso.md) fixe les permissions et profils attendus. Les preuves visuelles datées ne qualifient pas les fonctions futures.

## Identité de version et build — candidat du 14 novembre 2026

La zone permanente de diagnostic version/build présente l'identité propre du bundle
chargé, même avant connexion ou sans données métier. Version produit 0.0.1 et
Build ID commun décrivent l'ensemble distribué ; Interface, Dashboard et
Gateway restent trois provenances distinctes. L'identité frontend est compilée
depuis son package, jamais remplacée par une valeur du serveur. La politique
canonique Cargo et le build source capturé sont décrits dans le [guide FR](setup/release/README.fr.md#versions-and-updates)
et le [guide EN](setup/release/README.md#versions-and-updates).

Les deux lectures publiques ont lieu initialement puis sur actualisation
explicite, sans polling ni recherche de nouvelle release : status dashboard
local et status de son gateway configuré, [contrat HTTP](api.md#build-status).
Elles omettent credentials/cookies, cache et referrer, refusent redirections
et réponse incompatible ; le lecteur frontend borne chaque lecture à 4 s,
4096 octets et 128 chunks. Une requête déjà en cours est partagée ; la fermeture
annule l'observation. Ces bornes frontend restent distinctes du proxy Rust 5 s/
8192 octets. Aucun échec ne déclenche une boucle de relance.

Chargement, route absente d'un ancien serveur, réponse invalide, délai, service
en erreur et connexion impossible ont des libellés distincts. Un ID/révision
absent reste inconnu ; une identité indisponible ne reprend pas l'ancienne
valeur comme courante. Les différences version/build sont visibles, y compris
un bundle ancien en cache ; révision hex normalisée pour la comparaison,
valeur reçue conservée. « Version concordante · build inconnu » et identité
incomplète restent distincts de « Identités concordantes ». Aucun de ces
libellés ne prouve santé, autorisation, readiness, compatibilité des bases ou
mise à jour appliquée. Il n'y a pas de bouton installer/appliquer une mise à
jour ni de contrôleur livré par cette fonction.

Conserver identité OVPT, thèmes, mobile, clavier/focus et annonce accessible
après les lectures terminées, sans répétition des états identiques. Cette
surface est active et couverte par les tests Rust et frontend V1 (`GET /api/v1/status`
et `GET /api/v1/gateway/status`, `front/src/build-identity.ts`). Les preuves
visuelles et résultats historiques gardent leur source.

The loaded frontend keeps its own compiled version/build before sign-in.
Dashboard and gateway are separate bounded public observations (`/api/v1/status`
and `/api/v1/gateway/status`); loading, unknown/unavailable and mismatches stay
explicit. Initial/manual refresh adds no release discovery, readiness claim,
updater or replacement of active sessions.

## Cibles de lancement, recherche et tendances

### Choisir une cible dans Sessions

Dans le contexte personnel, **Choisir une cible autorisée** propose les cibles actives de l’organisation pour lesquelles le compte possède `LaunchSession` et figure parmi les initiateurs. Le nom court est facultatif. L’opérateur peut renseigner `target.display_name` dans le document privé de provisionnement. Une cible sans nom est identifiable par sa référence opaque. Sélectionner une option renseigne l’identifiant et la révision. **Préparer le lancement** demande ensuite au contrôle de vérifier à nouveau cette paire et les droits du compte. La confirmation reste une action distincte.

La lecture paginée `GET /api/v1/human/owned/sessions/targets` rend l’identifiant, la révision et le nom publiable avec un reçu. Le navigateur efface les options au changement de contexte. Chaque page examine jusqu’à 256 cibles. Une page vide peut proposer de poursuivre. Une traversée terminée sans aucune option indique qu’aucune cible active n’a été trouvée pour ce compte. La saisie manuelle permet de présenter une référence connue si la découverte échoue. Après un changement de révision, relire les cibles avant de préparer à nouveau.

Pour retrouver un reçu, ouvrir **Reprendre une préparation existante**, saisir l’UUID de l’**Opération de préparation** et choisir **Relire la préparation**. Cette action consulte le reçu conservé par le contrôle via `GET /api/v1/human/owned/sessions/preparations/{operation_id}`. Le contrôle revalide le droit `LaunchSession` dans le contexte personnel actuel et vérifie que l’identité, l’appartenance et l’organisation correspondent à celles de la préparation. Pour une préparation OIDC, il vérifie aussi que la session d’authentification et sa génération sont celles d’origine. Le reçu affiche la cible, la révision retenue et l’échéance. Si l’échéance est passée, la carte indique **Expirée** et désactive la confirmation. Il faut une nouvelle préparation pour lancer la cible.

### Parcourir les registres

Dans **Brokers**, **Workers**, **Ressources** et **Utilisateurs**, le filtre instantané et le tri portent sur les lignes déjà chargées. **Rechercher sur le contrôle** recommence la lecture à la première page et transmet `q` au registre. Le texte comporte de 1 à 64 caractères. Les lettres, chiffres, espaces intérieurs et signes `- _ . @` sont acceptés. La recherche compare sans distinction de casse les métadonnées publiables dans le contexte courant. Le curseur est lié au texte recherché et aux droits. **Effacer la recherche** reprend le registre à sa première page.

Chaque requête de recherche examine au plus 256 positions candidates. Une page peut donc contenir zéro correspondance et proposer une page suivante. Le nombre affiché et le reçu portent sur la page retournée. Le contrôle réévalue les droits et applique son budget durable à chaque lecture.

### Lire les tendances du Journal

Le compteur de décisions et sa répartition utilisent la télémétrie de la période choisie. À défaut, seule une synthèse complète du journal couvrant cette même période peut fournir un total. Sur 30 jours, la synthèse fournit le total et le graphique d’activité indique sa propre fenêtre de 7 jours. Sur une heure, le total reste indisponible si la télémétrie manque.

La répartition locale compte jusqu’aux 25 événements les plus récents parmi les lignes chargées qui passent les filtres. **Lire les tendances** interroge séparément `GET /api/v1/human/journal/trends?window=…` lorsque le contexte offre `journal_trends_read`. Le serveur groupe les événements lisibles selon leur date de réception UTC. La première borne de chaque tranche est incluse et la dernière exclue.

| Fenêtre | Tranches |
|---|---|
| 1 heure | 12 de 5 minutes |
| 6 heures | 12 de 30 minutes |
| 24 heures | 24 de 1 heure |
| 7 jours | 7 de 24 heures |

Le contrôle examine jusqu’à 4 096 positions du journal. Lorsqu’une archive ou cette limite peut masquer une réception de la tranche, ou qu’une couverture partielle est signalée, la tranche porte la mention **Couverture indéterminée**. Les hachures et le tableau rendent cet état explicite. Pour les tranches couvertes, le graphique et le tableau utilisent les mêmes effectifs de décisions autorisées, refusées, à revoir ou sans décision précisée. Les flèches parcourent les tranches. Chaque lecture a un reçu et une date d’évaluation. Un changement de contexte retire la série.

## Créer et intervenir sur une session — cible autorisée le 15 novembre 2026

Le [contrat FR](engineering/SESSION_CONTROL.fr.md) et le [contrat EN](engineering/SESSION_CONTROL.md) rendent obligatoires deux actions nominatives : Nouvelle session et Envoyer une consigne. Le plan de contrôle durable et les vues owned sont implémentés (préparation/lancement retenus, consigne enregistrée/transmise/acquittée/inconnue, idempotence par opération stable, permissions distinctes côté serveur) ; la qualification de bout en bout sur runtimes et fournisseurs réels reste à conduire et n’est pas acquise par les seuls tests fixture. Cette section n’étend pas rétroactivement le périmètre qualifié.

Nouvelle session choisit une cible projet/source opaque autorisée, tâche initiale et client/mode permis ; résolution effective et prérequis viennent de Rust. Préparer ne lance rien ; Lancer confirme l’intention exacte. Un timeout propose la relecture de la même opération, sans second Submit. Aucun chemin, argv, moteur, credential ou réseau libre dans le formulaire.

Le détail d’une session propose une courte consigne seulement selon droits et canal effectifs. Afficher destination session/worker/tentative, limite et état réel : enregistré, transmis, acquitté au protocole ou livraison inconnue ; jamais « exécuté » sur simple écriture. Les anciens batch/TTY incompatibles sont nommés. Préserver le brouillon tant que l’admission durable reste inconnue, empêcher les doubles envois et ne pas relancer après une émission incertaine.

Le catalogue personnel nomme le profil conversationnel proposé par la cible et la révision du client. Une offre périmée donne un motif de refus avant lancement. Dans **Sessions → Canal de conversation**, les reçus successifs identifient la mise en file, l’intention d’émission, le cadre transmis, l’accusé du client et le résultat corrélé. Une consigne en vol au STOP peut encore recevoir une observation sur son époque d’origine. La mention « Livraison incertaine » laisse à l’utilisateur le choix de rédiger une nouvelle consigne dès qu’un canal autorisé est disponible. La zone de saisie mesure les octets UTF-8 et conserve le brouillon et le focus pendant les relectures du canal.

Quand un partage relu avec une identité nominative valide a changé de révision, le dialogue « Conflit sur les partages » affiche le statut HTTP 409. « Relire les ressources » revient à la liste du périmètre autorisé. L’utilisateur peut rouvrir le partage à sa révision courante et vérifier ses permissions avant une nouvelle modification.

LaunchSession, SendSessionMessage, lecture/contenu et ApproveLaunch sont distincts côté serveur. Changement d’identité/périmètre ou révocation purge brouillons, corps, reçus et callbacks périmés. Les contrôles restent accessibles au clavier et dans les thèmes clair/sombre et petits écrans ; conserver OVPT et la retenue visuelle de la supervision.

## Direction de conception

Le guide détaillé du mainteneur reçu le 30 octobre 2026 a guidé la refonte livrée en QA. Le front antérieur, avec barre latérale claire et accents turquoise, a été remplacé par le header clair et la navigation sombre fixes. La référence est transposée à **ai-guard**, à ses neuf vues et à ses données de supervision ; elle ne transforme pas le dashboard en page de vente ou en parcours fictif de dix chapitres. Les [preuves et captures réelles](engineering/evidence/2026-10-30/editorial-ui/README.md) identifient le rendu déployé.

### Contrat visuel et plan de réalisation

- Palette claire : fond `#FAFAF8`, texte `#101010`, navigation `#161714`, identité/action sombre `#111111`, citron `#E2F471`, survol citron `#EFFFA1`, texte sur citron `#171B07`, panneaux `#F0F0ED`, traits `#D4D4CF`, texte secondaire `#666662`, seconde lecture des titres `#8A8A84`. Focus général `#5555FF`, focus clair sur navigation sombre. Les verdicts gardent un sens textuel et leurs teintes discrètes ; ils ne deviennent pas des couleurs de marque.
- Arial/Helvetica/sans-serif pour texte et titres ; Courier New/monospace pour numéros, repères, dates et métadonnées. Corps16px/interligne1,55 ; grands titres `clamp(36px,4.2vw,62px)`, graisse500, interligne1 et espacement serré ; sections25px. Les logs et tableaux restent lisibles avec une densité adaptée. Aucune police distante.
- Conteneur1800px maximum, gouttière `clamp(20px,3.2vw,56px)`, traits1px, panneaux4–5px. Utiliser des lignes et de l'espace ; éviter une carte autour de chaque paragraphe. À la demande explicite du mainteneur et d'après ses deux visuels fournis, signature OVPT typographique forte, séparateur sobre et nom du produit ai-guard. Conserver les repères d'identité et de lecture seule ; aucune décoration orbitale.
- Remplacer la barre latérale générique par un header et une navigation sombre fixes en haut. Conserver les neuf destinations réelles, numérotées, le client authentifié et l'état du flux. Afficher la position de vue comme navigation, jamais comme progression de validation. Prévoir précédent/suivant avec destination annoncée et position stable. Actualisation, thème, export disponible et déconnexion gardent des emplacements identifiables ; aucun bouton sans effet.
- Adapter la hauteur réservée sous les commandes, compacter en paysage/écran court et garder les raccourcis numérotés accessibles sur mobile. Tests320px,390px,desktop et paysage : pas de débordement global, aucune donnée cachée sous les commandes. Le citron reste réservé à l'action et à la sélection. Les thèmes clair/sombre, le focus, le clavier, le mouvement réduit et les états réels restent obligatoires.
- Ajouter de la matière utile près des vues : ce qui est observé, déclaré, inconnu, périmé ou non facturable, et l'action de reprise disponible. Conserver les motifs serveur comme données. Les badges, tableaux, filtres, paginations, détails et erreurs restent fonctionnels ; aucun nouveau chiffre ni événement d'exemple dans le produit.

Réalisation éditoriale initiale (octobre 2026) : tokens/CSS, marque typographique, login, shell et navigation dans `front/src/{theme.css,style.css,main.ts}`. L'ancienne vue technique `control-view.ts` (jeton `viewer`) a depuis été intégralement retirée en lot D-6 (29 novembre 2026) au profit exclusif de l'interface nominative (`front/src/human-view.ts` et vues associées). Le français existant est conservé ; aucun sélecteur de langue inactif n'est ajouté. Les mesures de contraste et les tests clavier ne constituent pas un audit WCAG complet.

### Complément OVPT et thème sombre — demande du 30 octobre 2026

Les références du mainteneur sont le logo OVPT blanc sur noir et la bannière OVPT noire sur fond clair, avec séparateur et devise « Omnia Vincit Progressus Technologicus ». Leur adaptation est autorisée ; ai-guard conserve son nom de produit et ses contrats existants. Une signature typographique locale conserve la netteté aux tailles du header. Le favicon doit rester identifiable à16 et32px sur fond de navigateur clair et sombre ; une déclinaison compacte peut remplacer les quatre lettres à cette taille. Les images originales ne sont pas altérées. L'identité fournie ne désigne pas à elle seule un propriétaire légal ou un canal de support.

Le thème sombre précédent, dominé par des fonds olive, a été remplacé par des noirs neutres en couches distinctes, du texte ivoire, des métadonnées lisibles et des traits fins visibles. Le citron reste réservé à l'action ou à la sélection ; Suivant désactivé prend un fond gris neutre. Les mêmes surfaces et états que dans le clair ont été vérifiés, y compris authentification, tableaux denses, détails, focus et erreurs. Les commandes restent stables et le bouton de connexion visible à320×568 sans défilement initial. Le [lot OVPT livré](engineering/evidence/2026-10-30/ovpt-ui/README.md) rassemble les captures desktop/mobile/paysage, le contrôle du favicon16/32, les tests fonctionnels, la seconde revue et le parcours sur le dashboard Rust réel. La qualification globale du produit reste distincte.

Le mainteneur retient [Nothin’](https://www.noth.in/?ref=siteinspire) comme référence visuelle, à suivre autant que possible. Sa page d'accueil a été consultée le 29 octobre 2026 : typographie affirmée, hiérarchie de tailles marquée, base noir/blanc, grandes respirations, compositions franches et accents ponctuels. Ces principes guident les prochains chantiers visuels de l'IHM de contrôle.

Pour ai-guard, les titres structurent les vues, les actions essentielles se repèrent immédiatement et les listes, tableaux, logs et détails conservent une densité utile. Les couleurs sémantiques restent explicites pour les décisions, erreurs, inconnues et provenances. L'identité du client authentifié et les états de lecture demeurent faciles à distinguer.

La revue d'un changement visuel compare les vues principales à cette référence et vérifie desktop/mobile, thèmes clair/sombre, navigation clavier, focus, contrastes, mouvement réduit et activité dense. Elle inclut les états chargement, vide, partiel, périmé, déconnecté, interdit et erreur. Les captures complètent les parcours fonctionnels avec données réelles ; les preuves de l'interface livrée restent dans [VALIDATION.md](engineering/VALIDATION.md).

## Navigation entre ressources du tenant

Dans les vues **Supervision**, **Ressources**, **Workers** et **Sessions**, les relations entre ressources reposent sur les identifiants exacts de session ou de runtime reçus des API nominatives (`/api/v1/human/*`), avec provenance explicite ou inconnue. Elles ne prouvent ni délégation ni exécution et n'attribuent aucune identité de broker. Chaque source indique lecture, fraîcheur, périmètre et erreur éventuelle ; l'absence de correspondance dans une page ne signifie pas absence du tenant. La reprise d'une source retire son erreur résolue sans masquer une erreur indépendante. Le focus reste dans le dialogue ou le panneau lors des changements de liens et des reprises.

L'ancien parcours de navigation basé sur le jeton technique `viewer` a été retiré en D-6 ; l'intégralité de la navigation liée repose désormais sur les API nominatives `/api/v1/human/*` autorisées par le contexte sélectionné ([validation historique datée](engineering/VALIDATION.md#1er-novembre--navigation-liée-du-dashboard-et-reprises)).

## Lecture nominative du registre brokers

La vue **Brokers** lit `GET /api/v1/human/owned/brokers` (`profile: "human_broker_registry_owned_v1"`, recherche serveur `q=` 1–64 car.) pour les métadonnées d'infrastructure du tenant authentifié, dans le même dashboard Rust/TypeScript (l'ancienne route `/api/v1/human/brokers` est fermée `503` en mode `owned_sources`). Elle exige un contexte **administration** portant la capacité explicite `read_broker_registry`. Le contrôle Rust établit ses droits ; un rôle IdP, un nom de compte, `read_tenant_metadata` seul ou une sélection locale « admin » ne suffisent pas. L'ancien droit `read_tenant_metadata` conserve son filtre d'organisation sur les ressources. L'attribution/réactivation du nouveau droit appartient au contrôle authentifié/hors ligne, jamais à un administrateur d'organisation ; celui-ci peut conserver le droit existant, le garder dormant ou le retirer dans ses anciens droits. Le [guide EN](setup/identity/README.md#authorize-named-broker-registry-readers) et le [guide FR](setup/identity/README.fr.md#autoriser-la-lecture-nominative-du-registre-brokers) décrivent le membership typé sur Store15/16 ; [SSO EN](setup/sso/README.md#opt-in-to-broker-registry-reads)/[FR](setup/sso/README.fr.md#activer-explicitement-la-lecture-du-registre-brokers) ajoutent le plafond explicite sur claims vérifiés.

Après connexion et choix d'un contexte actuellement proposé, un contexte ne possédant que ce droit ouvre directement **Brokers enregistrés du tenant.**. Il ne reçoit pas implicitement `read_metadata` et ne lance aucune lecture automatique ressources/événements/export ou leur SSE. Dans un contexte mixte, entrer dans Brokers arrête les lectures/flux de l'ancienne vue ; en sortir annule et purge page brokers, positions et détails. Nouvelle identité, changement de contexte, expiration, révocation ou logout invalident les générations concernées : une réponse ou callback tardif ne repeuple pas une vue cachée. Un gain de droits exige un contexte courant et une sélection explicite.

Le tableau **Registre des brokers** indique **Broker / incarnation**, **État du bail**, **Autorités déclarées**, **Dernière réception observée**, **Expiration** et **Détails**. **Détails du broker** reprend uniquement les métadonnées de la page datée : incarnation courante, révisions exactes, heures d'autorisation/révocation, heartbeat et reçu durable du contrôle. Les révisions et séquences restent des chaînes décimales, sans conversion flottante. Une autorité masquée affiche **Identifiant masqué** ; son ID vaut `null` et son runtime reste déclaré. Les éléments sensibles, grants bruts et credentials ne sont pas une vue cachée à révéler dans le détail : ils sont exclus du contrat humain.

| État serveur | Libellé réel de la vue | Lecture correcte |
|---|---|---|
| `unseen` | Heartbeat non reçu | Aucun heartbeat pour l'incarnation courante ; une ancienne réception peut rester visible. |
| `current` | Bail courant | Bail enregistré courant, sans preuve de worker en fonctionnement. |
| `stale` | Bail périmé | Dernier bail non courant ; état runtime et quota restent inconnus ici. |
| `expired` | Autorisation expirée | Fin de validité du grant, sans effet d'arrêt observé déduit. |
| `revoked` | Autorisation révoquée | Révocation du registre, sans arrêt moteur ou libération de quota déduits. |
| `clock_uncertain` | Horloge incertaine | L'évaluation ne permet pas une fraîcheur fiable. |

**Heartbeat déclaré · réception observée** distingue l'assertion du broker de sa réception par le contrôle. **Heartbeat d’une ancienne incarnation** garde visible ce fait historique sans le transférer à la nouvelle incarnation. Le pied de vue conserve **Évaluation serveur**, `source tenant_broker_registry`, `cohérence live_keyset` et l'inventaire runtime inconnu. Le détail d'une ligne provient de cette page, sans endpoint de détail ni nouvelle observation moteur. Kubernetes est une autorité déclarée ; aucune création de pod n'est démontrée. Les lignes doivent provenir d'un véritable enregistrement/grant/heartbeat du contrôle : aucune fixture ou activité inventée dans le produit.

Le client demande25 lignes, avec un plafond serveur de100 éléments et256Kio pour l'enveloppe complète. **Page suivante**, **Page précédente** et **Première page** utilisent les curseurs de cette traversée live ; aucun total global ou snapshot n'est inféré. Les lignes peuvent changer entre pages. Les positions restent liées au contexte, à sa version d'autorisation et à la limite ; les curseurs brokers ne servent ni aux ressources ni au flux. La traversée serveur est bornée à1000pages/16Mio dans le contexte d'au plus300secondes. Les détails se ferment par Échap et retrouvent leur déclencheur quand il reste disponible ; le tableau dispose d'une zone de défilement clavier sur petit écran.

Les états **Chargement du registre…**, **Registre indisponible**, **Aucun broker enregistré à cette lecture** et **Fin de cette traversée live** sont distincts. Seule une lecture réussie permet d'affirmer une page vide, sans déduire zéro worker. Une erreur après succès conserve la dernière page datée avec **Données périmées · dernière lecture conservée**, sauf si les droits imposent son retrait. Un403 retire page, détails et curseurs, interdit les lectures automatiques et propose **Relire mes accès**. Le client traite401 comme une fin de session et exige un contexte proposé après expiration/révocation. Aucun repli viewer/runner.

L'actualisation automatique est déclenchée au plus toutes les30secondes lorsque cette vue est visible et autorisée ; **Actualiser** permet une action explicite. Ce rythme ne garantit aucun délai de réponse, de notification ou de retrait des droits : latence, files d'attente, suspension du navigateur et panne de contrôle restent possibles. Il n'existe pas de flux SSE brokers ; le flux des ressources ne couvre pas le registre.

Le [GET humain](api.md#registre-brokers-humain--human-broker-registry) exige un reçu durable avant toute restitution, même vide, dans les budgets humains F1 tenant/principal partagés. Le reçu prouve l'enregistrement de la lecture, ni sa livraison ni une exécution runtime. Le Store projette et audite dans une transaction ; la route réauthentifie avant publication. Une révocation peut donc laisser un reçu durable sans publier la page. Une panne d'audit bloque la lecture. Le navigateur ne reçoit ni clé technique, grant brut, credential workload, ni accès moteur Docker/Podman/Kubernetes.

Un 429 `audit_read_budget_exhausted` avec `contact_operator`, y compris durant le préflight identité du proxy dashboard, arrête les lectures automatiques. Tick, visibilité, navigation ou resélection ne réarment pas ce refus cumulatif. La dernière page encore permise reste datée/périmée. Après intervention sur l'occupation/politique d'audit, **Relire après intervention de l’opérateur** autorise une tentative explicite ; seul un succès courant permet de reprendre. Un 429 temporaire de capacité ou un 503 transport reste distinct. Ne pas supprimer d'audit, réinitialiser la base ou renouveler les credentials pour contourner un budget.

Cette vue ne remplace pas la cible à360° ci-dessous. Elle ne qualifie ni fédération multi-brokers, connexion runtime distante, agrégation workers/agents/sandboxes/sessions/usage, capacité100 ou release production. L'usage non observé reste inconnu et l'allocation non facturable. Les tests de DTO et fixtures frontend ne prouvent pas un parcours réel : le futur contrôle sur dashboard/gateway conteneurisés avec vrais logins local/OIDC et brokers réellement enregistrés doit corréler rendu, contexte, version d'autorisation et reçu, refus A/B, purge et logout. Sa preuve reste distincte dans l'état/validation d'ingénierie ; aucune capture de fixture ne la remplace.

## Supervision unifiée nominative — candidat du 10 novembre 2026

La destination **Supervision** du dashboard nominatif réunit sur une page les sources que le contexte sélectionné accorde : registre des brokers, registre des workers et ressources autorisées (sessions, agents, sandboxes, projets). Elle s'ajoute aux vues existantes sans changer leurs atterrissages : chaque contexte proposé garde **Ouvrir …** et gagne **Superviser administration · tenant** ou **Superviser personnel · tenant**. Le parcours, les libellés, la table des refus et le budget de lecture sont décrits dans les guides [anglais](setup/supervision/README.md) et [français](setup/supervision/README.fr.md) ; les preuves et écarts de la composition sont dans le [registre d’intégration](engineering/evidence/2026-11-10/unified-control-ui-integration/README.md).

Différences avec les registres exacts **Brokers** et **Workers**, qui restent la référence pour parcourir tout un registre page par page (l'ancien onglet **Fédération** et la route `/api/v1/human/federation/workers` ont été retirés en V1) :

- lecture de 100 lignes par page au lieu de 25, fenêtre bornée (500 workers, 100 brokers, 300 ressources) et jamais de total du tenant : tout compte est « n affichés sur N chargés » ;
- recherche, filtres et tri appliqués aux seules lignes chargées, annoncés comme tels ; le registre n'offre aucun filtre d'état côté serveur ;
- jointures par identifiant exact seulement : broker ↔ worker par les associations d'autorité renvoyées par le contrôle, worker ↔ session par la référence déclarée ; la relation agent / sous-agent n'est pas fournie par le contrat nominatif et reste affichée comme inconnue ;
- bandeau par source (fraîcheur, dernière lecture réussie, couverture) où une lecture en échec, une source non accordée et une lecture vide réussie restent trois états distincts ; la composition est toujours annoncée partielle, l'inventaire runtime inconnu ;
- actualisation de la seule flotte à un rythme réglable (30 s, 2 min, manuel), arrêtée onglet masqué, au-delà de deux pages chargées, après un refus ou à l'arrêt du budget durable ; un contexte sans registre n'affiche aucun rythme et l'annonce comme « non accordé », jamais comme un refus ;
- un `403` de la lecture composée arrive sans motif lisible : toutes les sources et tout détail ouvert sont retirés et l'identité est relue une fois, ce qui distingue un contexte révoqué ou expiré (retour au choix du contexte) d'un registre refusé (les ressources sont relues) ;
- une seule région d'annonce par vue, dans son bandeau (une phrase à chaque changement d'état d'une source, jamais lors d'une actualisation automatique sans changement), et une alerte créée une fois par erreur ; les lignes de résultat suivent chaque frappe et ne sont pas des régions d'annonce ; en Supervision, la région du bandeau dit le compte d'une liste une fois, après une pause d'une demi-seconde qui suit une recherche ou un filtre, et à la fin d'une lecture qui le change (première lecture, page chargée, actualisation qui change le nombre de lignes), jamais pour une actualisation automatique qui ne change aucun compte ; une lecture demandée par la personne dit toujours son issue : lorsqu'elle n'a changé ni état ni compte, la région redit l'état des sources, ou l'erreur encore affichée après un nouvel échec identique ; une phrase identique à celle que la région porte déjà est dite en vidant la région puis en l'y réécrivant une fois, un dixième de seconde plus tard (écritures constatées dans la page, aucune aide technique exécutée) ; un détail ouvert a sa propre région et annonce en une phrase l'issue d'une lecture d'événements de session, jamais leur liste ; dans le Journal, la ligne de résultat change à chaque lot : les événements en direct le sont par leur nombre, au plus toutes les 15 secondes, le résultat d'une recherche ou d'un filtre après une pause de saisie, et le résultat d'une lecture demandée par la personne (page plus ancienne, limite à une ressource ou son retrait, relecture) une fois, quand cette lecture a réussi et que le direct qu'elle rouvre est établi ou refusé, dans la même phrase que l'état s'il change, jamais pour un lot en direct ;
- des lignes conservées d'une publication à l'autre : une ligne inchangée n'est ni reconstruite ni déplacée, même lorsqu'une autre ligne change de place dans le tri, si bien que focus, sélection de texte et clic en cours survivent à une actualisation ou à un lot en direct ; une ligne modifiée est reconstruite et rend le focus à la même commande ; un changement de l'ordre de tri conserve le focus des lignes déplacées, pas leur sélection de texte ; un détail ouvert est mis à jour section par section, une actualisation sans autre changement n'y remplaçant que la ligne datée ou le reçu de lecture ; dans les vues Supervision et Journal, leur détail et l'offre de reprise, une commande qui lance une lecture (actualisation, relecture, page suivante, événements d'une session, « Réessayer », « Reprendre », « Actualiser » de la barre de destinations) reste focalisable tant qu'une lecture est en vol : annoncée indisponible (`aria-disabled`), elle ignore une nouvelle activation et garde le focus pendant la lecture et après elle ; si sa lecture la fait disparaître, le focus passe à ce qui la remplace, jamais au corps de la page ; seul l'arrêt du budget de lecture la désactive ou la retire ;
- à 740 px et moins, les tables denses de cette vue deviennent des blocs étiquetés sans défilement horizontal, et la barre de destinations devient une rangée unique défilable à partir de cinq destinations, à hauteur de dock constante ; à toute largeur, le bord qui cache d'autres destinations s'estompe et une destination qui prend le focus est ramenée entièrement dans la zone visible.

Le tableau conserve la page plus ancienne demandée même si elle dépasse la fenêtre de 1 000 lignes. Les lignes les plus récentes quittent alors le tableau et le direct est suspendu. Si une arrivée en direct avait déjà retiré des lignes du bas, la page demandée ouvre une fenêtre distincte pour éviter une discontinuité dans le tableau et les exports. **Revenir aux plus récents** relit la première page et rétablit le direct quand il est disponible. Les filtres restent en place.

La destination **Journal** liste les événements autorisés du contexte, les plus récents d'abord (`GET /api/v1/human/events/recent`, 100 par page, fenêtre de 1 000). Lorsque le profil sert le direct, le flux démarre à la position renvoyée avec la page lue. Il insère les nouveaux événements en tête sans rejouer l'historique ni créer de doublon, et affiche son état (connexion, connecté, reconnexion, suspendu onglet masqué, refusé, arrêté). Une indisponibilité temporaire annoncée par le contrôle (`retry`) est une déconnexion : le flux est rouvert depuis la dernière position livrée, avec un délai croissant et six tentatives au plus, puis s'arrête en le disant. La limite à une ressource est son seul filtre serveur. Les vues **Ressources** et **Événements** gardent leur lecture depuis le plus ancien. Leur flux part du début de l'historique autorisé sur les profils qui le servent.

Sur une source SQLite native en format 15 ou 16, le **Journal** et son flux en direct affichent les métadonnées autorisées. Depuis **Workers** ou le **Canal de conversation**, le lien de session ouvre le Journal limité à cette référence. Le retour au détail relit l’identifiant dans le même contexte. Les détails proposent la copie explicite des identifiants publiés de session, worker, broker et reçu. Dans **Quotas et usage**, un produit mémoire-durée s’exprime en Gio·s et le tri s’applique à la page affichée.

Dans **Ressources**, choisir la ressource puis ouvrir ses événements. Le serveur vérifie les capacités du compte et les permissions propres à la ressource pour chaque lecture, y compris au passage à la page suivante. Le détail de contenu nécessite la référence de la ressource ou l’identifiant exact d’un événement. L’export de contenu demande les droits de métadonnées, de contenu et d’export sur la ressource choisie. Le téléchargement est proposé après réception de toutes les pages et de leurs reçus. Une révocation retire la sélection. L’épuisement du budget ou un préfixe d’historique archivé interrompt l’export avant téléchargement. Le catalogue du contexte indique les opérations offertes par le profil de stockage. [Guide du profil owned](setup/identity/OWNED_SOURCES.fr.md)

Après l'expiration d'un contexte (300 secondes au plus, jamais renouvelé), les données sont retirées et l'identité relue. Si le contrôle propose exactement un contexte de même attribution, la liste des contextes offre **Reprendre la supervision · …** ou **Reprendre le journal · …**, bouton qui reçoit le focus ; aucune donnée n'est lue avant ce clic, qui rétablit la vue et les filtres saisis. L'offre a la durée du contexte proposé : passé ce délai elle le dit, et le clic relit alors les accès avant de rouvrir la vue sur le contexte équivalent proposé à ce moment, en répétant cette lecture sans autre clic tant que le contrôle propose encore le contexte expiré (trois lectures automatiques au plus pour chaque clic) ; un onglet masqué avant la réouverture de la vue met fin à cette confirmation, même si le contrôle propose entre-temps un contexte valide : rien ne se rouvre et aucune de ces relectures ne démarre onglet masqué, la page le dit, et au retour sur l'onglet les accès sont relus : la reprise est proposée de nouveau, avec le focus et pour un nouveau clic, si le contrôle propose alors un contexte de même attribution ; onglet masqué, il ne reste que la fin d'une lecture déjà en vol et, à la perte du contexte, le retrait immédiat de ses données suivi d'une lecture d'identité ; un renouvellement de session OIDC est nommé comme tel, pas comme une expiration. Révocation, changement de droits, refus, déconnexion et navigation volontaire n'offrent aucune reprise.

Une vue détient les données serveur à la fois : quitter Supervision annule ses lectures et retire ses lignes et détails ; les filtres saisis sont conservés tant que le même contexte reste sélectionné, puis effacés avec lui. Cette vue ne livre pas la cible à 360° ci-dessous : ni utilisateurs et appartenances, ni quotas, usage, politiques, configuration effective ou mutations d'administration, ni vue sur plusieurs tenants, ni vue personnelle des workers.

Le Journal nomme les remplacements et demandes de révocation de politique réseau attachés à une session autorisée. Pour ces événements natifs observés par le gateway, il indique la couverture du registre, conserve le type technique et affiche « Aucune décision de connexion ». Il utilise les métadonnées de la sélection autorisée. La couverture des tentatives et connexions effectives relève du raccord egress runtime. [Recette du Journal egress](../tests/e2e/README.md#rejouer-le-journal-des-politiques-egress-dans-chromium)

## Vues utilisateur et administration unifiée — cible à livrer

Complément du mainteneur, 31 octobre 2026 : l'IHM doit refléter les [axes de configuration](sso.md#configuration-par-axes-indépendants), l'identité, les permissions effectives et le périmètre autorisé. **Cible complète à implémenter et qualifier.** Les neuf vues techniques `viewer`, la consultation nominative des ressources et la lecture limitée du registre brokers ci-dessus ne constituent pas cette administration complète. Leurs preuves ne qualifient pas les parcours administrateur ci-dessous.

Conserver une seule application frontend et une identité visuelle commune, avec des vues utilisateur et administrateur adaptées. La navigation, les informations et les commandes découlent d'un contrat typé d'identité, de périmètres et de capacités établi par le contrôle Rust ; le navigateur ne déduit pas des droits d'un nom de compte ou d'un claim non vérifié. Le nom externe de rôle reste configurable. Un même utilisateur peut disposer de permissions différentes selon son périmètre ; distinguer le contexte personnel et l'administration lorsque les deux sont autorisés.

| Vue | Informations et parcours attendus |
|---|---|
| Utilisateur | Ses sandboxes et les ressources explicitement partagées avec lui, agents/sous-agents, sessions, demandes, décisions, événements, résultats et exports autorisés ; limites applicables, état de connexion du client IA et paramètres qu'il peut réellement modifier |
| Administrateur | Vue unifiée de l'organisation et des tenants explicitement administrés : utilisateurs et appartenances, agents/sous-agents, sessions, sandboxes, workers, brokers/hôtes/runtimes, quotas, usage observé, politiques, décisions, audit et incidents ; gestion selon les seules permissions déléguées |
| Synthèse à 360° | Situation globale puis accès aux détails par utilisateur, tenant autorisé, projet, session, agent, worker ou broker ; filtres cohérents entre vues, liens de causalité et retour au contexte sans devoir consulter un dashboard par worker |
| Configuration et diagnostic | Profils IA effectifs, modèle, mode abonnement/API/interne, provenance des réglages, paramètres réseau/TLS et identité locale/OIDC selon les droits ; prérequis manquants, restrictions administratives et actions de reprise explicites, sans afficher de credential |

La vue à 360° couvre tout le périmètre autorisé, y compris plusieurs brokers ou plusieurs tenants rattachés à une organisation lorsque le contrôle l'autorise. Elle ne donne aucun accès implicite aux autres clients. Les droits sur métadonnées, contenus sensibles, export et mutations sont distincts ; voir une ressource ne donne pas automatiquement le droit d'en consulter tous les messages ou de l'administrer. La configuration personnelle simple sans SSO ne doit pas imposer les écrans de gestion d'entreprise.

Le control plane autorise et agrège les sources ; le frontend ne fusionne pas des périmètres en faisant autorité et ne reçoit aucun credential global. Les bases clients restent distinctes. Chaque synthèse précise portée, filtres, période, provenance, fraîcheur et sources absentes ou déconnectées. Un total global ne se déduit pas d'une page chargée ; aucune collecte partielle ne devient zéro activité, aucune réservation ne devient consommation réelle ou montant facturé. Les états et configurations affichés sont fournis par les API, sans compteur ni capacité inventés.

Le changement de rôle, de périmètre, la révocation, l'expiration ou la déconnexion doivent invalider les lectures et abonnements concernés et retirer les données devenues interdites, y compris détails ouverts et caches. Les URL directes, recherches, exports et flux temps réel respectent les mêmes autorisations côté serveur. Les refus, limitations et mises à jour manquantes restent visibles avec un moyen de reprise approprié. Le dashboard conserve les thèmes, la navigation clavier, les commandes stables et la lisibilité à 320/390 px et sous charge.

Les opérations de gestion passent par des contrats API Rust explicites, validés et audités avant effet ; aucun accès moteur depuis le navigateur. Ne pas ajouter de commande sans effet, d'écran de démonstration ni de sélection locale « admin » pour simuler ce comportement. La livraison exige ensemble les contrats serveur, l'agrégation autorisée, les vues frontend, la documentation et les [preuves de rôles et de fraîcheur](engineering/TEST_STRATEGY.md#identité-individuelle-sso-et-découverte--à-qualifier).

### État de réalisation — lot G08, 21 novembre 2026

Réalisé sur la branche du lot, à qualifier : catalogue `operations` (28 opérations) servi par Rust avec chaque contexte et seule source des décisions de navigation du dashboard ; capacités `read_memberships`, `read_configuration`, `launch_session`, `send_session_message` et `approve_egress` admises après le marqueur explicite des droits humains ; synthèse `GET /api/v1/human/summary` en une transaction et vue **Vue 360°** / **Mon espace** (registre des états, flotte par broker, points d’attention) ; lectures d’administration **Utilisateurs** (appartenances), **Quotas et usage** et **Configuration** (types et modes, sans adresse ni chemin). Le profil de sources possédées ouvre le changement d’appartenance aux contextes d’administration qui détiennent les deux droits et disposent du marqueur. Lorsque la réponse d’un POST est perdue, le dashboard retire les données du contexte et propose une reprise explicite avec une offre équivalente à jour. Le même UUID et le même contenu permettent au contrôle de retrouver le reçu. Les changements de partage restent à qualifier, ainsi que la parité du profil de sources possédées (installation journalisée du marqueur et variantes possédées de ces lectures) et vue inter-tenants d’une organisation. Tant qu’une route n’est pas servie, le catalogue l’annonce `not_in_this_build` ou `profile_unavailable` et le dashboard ne l’appelle pas. Les preuves Rust, Node et Chromium de cette réalisation sont consignées dans l’état d’ingénierie ; aucune n’est transférée à la qualification production.

### État de réalisation — lot G08 & retrait Legacy D-6, 29 novembre 2026

Réalisé sur la branche d'intégration V1 (`claude/v1-integration-20261121`) : sur le profil `owned_sources`, seul profil admis en V1 depuis la décision de retrait du Legacy du 29 novembre 2026, le **Journal** reçoit le direct en métadonnées depuis la position scellée par sa première page (`events_stream` servi, `GET /api/v1/human/stream?view=metadata&cursor=…`) ainsi que les **Tendances** UTC (`GET /api/v1/human/journal/trends?window=1h|6h|24h|7d`). Les vues **Ressources**/**Événements**, qui partiraient du début de l’historique, lisent à la demande sur ce profil. Chaque lecture du flux revalide appartenance, révision et ACL dans la transaction du Store ; une révocation ou un changement de révision ferme le flux, et le dashboard retire les données selon les règles existantes. Côté contention, l'arbitrage `FairTurnstile` / `WRITER_GATE_WAIT = 5 000 ms` avec priorité écrivain (`run-14` / `run-16`) remplace l'ancienne attente de 300 ms sans file : les polls SSE cèdent face aux mutations déléguées, consignes et STOP. La **Vue 360°** ajoute la ligne **Utilisateurs** (`memberships`, comptes seulement) et une colonne **Détail** qui ouvre la vue détaillée d’une ligne lorsque le catalogue sert cette vue. Les limites Contenu/Export sont tirées du catalogue Rust. Le **lot D-6** a purgé côté frontend l’intégralité de l’UI Legacy par jeton `viewer` (les neuf vues techniques, le sélecteur `#access-mode`, `#viewer-token`, `front/src/api.ts`, `control-view.ts`, `control.ts`, `model.ts`, `retention.ts`, `types.ts`, les routes historiques `/api/*`, `/api/v1/human/brokers`, `/api/v1/human/federation/workers`, `migration_required` et le marqueur `snapshot_only`). L’accès nominatif local/OIDC est désormais l’unique point d’entrée de l’IHM.

### Modernisation UI/UX 2026 OVPT et carte Intégrité d'audit (6 décembre 2026)

Sur la même base 0 dépendance npm runtime (`front/src/`), la modernisation 2026 consolide les **13 surfaces livrées en V1** :
1. **Connexion + Identité de build** (`main.ts`, `build-identity-view.ts`, `GET /api/v1/status` & `GET /api/v1/gateway/status`),
2. **Contextes** (`human-view.ts`, sélecteur de contexte personnel / administration avec durée restante et capacités traduites),
3. **Vue 360° / Mon espace** (`overview-view.ts`, `overview-chart.ts` : bandeau 4 KPIs, ratios SVG, barres quotas à seuils couleur exactes `BigInt`, **Points d'attention** mis en avant, zéro CLS au changement de période),
4. **Supervision** (`supervision-view.ts` : flotte Workers, Brokers et Ressources autorisées avec barres de santé et fraîcheur par source),
5. **Journal d'audit + Tendances** (`journal-view.ts`, `journal-trends-view.ts` : flux SSE métadonnées, pilules de décision, tranches UTC `1h/6h/24h/7j`),
6. **Sessions** (`session-launch-view.ts`, `session-conversation-view.ts`, `session-message-view.ts`, `session-stop-view.ts` : découverte des cibles autorisées, stepper Launch, Command Deck 2 colonnes, stepper horizontal **Conversation v2** 5 nœuds, compteur UTF-8 et action **STOP**),
7. **Ressources + Partages délégués** (`human-view.ts`, `delegation-views.ts` : recherche serveur `q=`, filtres, conflits 409 explicites),
8. **Événements par ressource** (`human-view.ts` : bascule métadonnées/contenu et export borné),
9. **Brokers** (`human-view.ts`, `GET /api/v1/human/owned/brokers` : recherche serveur `q=`, état du bail et checkpoints datés indépendamment),
10. **Workers** (`human-view.ts`, `GET /api/v1/human/workers` : recherche serveur `q=`, autorités de lancement/inspection et liens vers le Journal),
11. **Utilisateurs & Appartenances** (`admin-views.ts`, `delegation-views.ts` : recherche serveur `q=`, édition déléguée groupée par domaine),
12. **Quotas et usage** (`admin-views.ts` : tuiles KPI, barres de seuils, pagination horizontale `1/10/25/50` et allocations `billable=false`),
13. **Configuration effective + Intégrité d'audit** (`admin-views.ts`, `admin-model.ts` : regroupement par axe avec provenance et carte **Intégrité de l'audit** déclenchée à la demande sur `GET /api/v1/human/admin/integrity`, jamais appelée automatiquement).

Restent explicitement hors périmètre V1 ou à qualifier : le parcours Chromium natif multi-brokers physiques distants, la synthèse inter-tenants d’une organisation, la relation agent/sous-agent (non fournie par le contrat), les vues `egress_*` (`NotInThisBuild`) et un audit WCAG complet avec lecteur d'écran.

## Périmètre livré

Le dossier `front/` contient une interface TypeScript et Vite sans framework ni dépendance JavaScript d’exécution. La production utilise les fichiers statiques de `front/dist/`, servis par le service Rust dashboard. Aucun hébergement public ni service cloud n’est nécessaire.

L’interface sert exclusivement les parcours nominatifs [locaux](setup/identity/README.fr.md) et [OIDC Web/CLI](setup/sso/README.fr.md) sur le profil de sources possédées : **13 surfaces** (Connexion/Build, Contextes, **Vue 360°** / **Mon espace**, **Supervision**, **Journal & Tendances** en métadonnées temps réel, **Sessions** [lancement, Conversation v2, STOP], **Ressources & Partages**, **Événements**, registres **Brokers** possédés et **Workers**, **Utilisateurs**, **Quotas et usage**, et **Configuration & Intégrité d'audit**), strictement pilotées par le catalogue d’opérations servi par Rust. L’ancien parcours technique `viewer` en neuf vues (`front/src/api.ts`, `control-view.ts`, `types.ts`, routes `/api/*`) a été retiré le 29 novembre 2026 (lot D-6). Les opérations `launch_approve`, `session_messages_read`, `session_attribution_read` et les sept opérations `egress_*` restent annoncées `not_in_this_build` par Rust et ne sont pas appelées. Les qualifications et limites restent celles des guides et des preuves datées.

## Authentification et frontières de confiance

Fonctionnement de l’authentification nominative locale/OIDC dans le dashboard (`front/src/main.ts` et `front/src/human-api.ts`) :

- Le formulaire demande un credential personnel local ou démarre une connexion OIDC (PKCE S256 côté Rust). Le champ secret local est immédiatement vidé lorsqu’une tentative commence.
- Le credential vit seulement dans une instance JavaScript en mémoire. Aucun cookie de jeton applicatif, paramètre d’URL, `localStorage`, `sessionStorage` ou IndexedDB ne le conserve.
- Les requêtes utilisent `Authorization: Bearer …`, `X-AiGuard-Context` pour les routes de contexte, `credentials: omit`, `cache: no-store` et `redirect: error`. Un refus `401` ferme immédiatement la session dès réception des en-têtes ; une révocation ou un changement de droits retire le contexte et efface toutes les données et détails affichés. Une réponse tardive d’un ancien client ou contexte est ignorée.
- Le client n’accepte que les routes nominatives fermées sous `/api/v1/human/` sur la même origine et valide chaque DTO en mode fail-closed.
- Une actualisation de la page déconnecte la session locale (ou réinterroge la session OIDC selon les guides SSO). Le thème suit initialement le système, puis le bouton clair/sombre agit uniquement sur la page courante.
- Les commandes, noms d’agents, sorties et objets JSON sont traités comme du texte. Le DOM utilise `textContent`, `createTextNode` et des nœuds construits explicitement, sans `innerHTML`, `eval`, gestionnaire inline ou URL fournie par un agent.
- Le document inclut une CSP stricte : scripts et styles de même origine, aucune source externe, `object-src 'none'` et `base-uri 'none'`. Le service Rust ajoute ses en-têtes de sécurité, notamment la protection contre l’intégration en iframe. Aucune police ni icône n’est téléchargée depuis un CDN.

La CSP du serveur de développement est adaptée uniquement aux styles injectés par Vite : un nonce aléatoire par lancement est fourni à Vite et à la directive `style-src`. Les WebSockets sont limités aux adresses locales de développement. Le bundle de production conserve une politique sans scripts ni styles inline.

## Contrat HTTP (historique `viewer` retiré en D-6)

Dans **Quotas et usage**, l’opérateur peut afficher 1, 10, 25 ou 50 allocations terminales par page. La valeur initiale est 50. Un changement de taille relit la première page et efface les anciens curseurs. Les commandes de page suivante et précédente conservent la taille sélectionnée. Après un épuisement du budget, la reprise passe par l’action explicite d’actualisation.

Les contrats frontend nominatifs actifs sont dans `front/src/human-model.ts`, `front/src/human-owned-brokers.ts`, `front/src/summary-model.ts`, `front/src/admin-model.ts`, `front/src/session-launch-model.ts` et `front/src/session-message-model.ts`. Le client ne consomme plus aucune route historique `viewer` (`/api/overview`, `/api/agents`, `/api/sandboxes`, `/api/events`, `/api/stream`, `/api/export`, `/api/integrity`, `/api/v1/workers`, `/api/v1/quota`, `/api/v1/usage`, `/api/v1/human/brokers`, `/api/v1/human/federation/workers`) ; il utilise exclusivement `/api/v1/human/*`, `/api/v1/status`, `/api/v1/gateway/status` (et `/auth/oidc/*` lorsque le SSO est configuré).

## Temps réel et états incomplets

Le flux SSE nominatif (`GET /api/v1/human/stream?view=metadata&cursor=…`) est lu avec `fetch`, `ReadableStream` et un `TextDecoder` UTF-8. Le parseur (`front/src/sse.ts`) supporte les coupures entre fragments, CRLF/LF/CR, commentaires, champs `data` multiples et identifiants. Un message dépassant la borne mémoire (256 Kio) interrompt le flux par erreur de contrat au lieu de laisser croître le tampon sans borne. Chaque lot reçu est validé en mode fail-closed avant d’avancer la position opaque de reprise.

Après coupure temporaire, le client se reconnecte avec la dernière position opaque confirmée en paramètre `cursor` (jamais `Last-Event-ID`, et aucune authentification dans l’URL SSE) avec un délai exponentiel de 1 à 30 secondes. Une erreur terminale `event: error` est interprétée selon son code : `401` ferme la session, `429` (`audit_read_budget_exhausted`) suspend immédiatement les lectures automatiques, et une révocation de contexte retire les données et détails affichés. La déconnexion ou la fermeture du Journal annule immédiatement le flux et toute relance programmée.

Une reconnexion, un refus d’authentification, un refus de permission, un budget de lecture atteint et une API indisponible ont des états dédiés. Les erreurs de lecture ne sont jamais présentées comme une absence d’activité. Le Journal conserve au plus 1 000 événements en mémoire ; l’historique antérieur reste rechargeable page par page par curseur opaque.

## Workers, quotas et allocations

Ces vues lisent les contrats nominatifs V1 du contrôle (`/api/v1/human/workers`, `/api/v1/human/admin/quota`, `/api/v1/human/admin/usage`), sans déduire un worker des journaux fournisseurs ni des sandboxes historiques. Le périmètre est celui du tenant et du contexte authentifiés côté Rust ; aucun sélecteur, header ou paramètre ne choisit un autre client. Dans le navigateur, les actions d'écriture autorisées selon le catalogue Rust portent sur la vue **Sessions** (préparation/lancement nominatif, consignes **Conversation v2** et arrêt **STOP** via `POST /api/v1/human/owned/sessions/{id}/stop`) et sur les délégations d'administration (**Utilisateurs** et **Partages**) ; aucune modification de quota, aucun règlement opérateur (`settle_execution`) ni aucun accès direct au moteur Docker/Podman/Kubernetes n'est exposé depuis le navigateur.

Le registre sépare l’état durable (`reserved`, `preparing`, `created`, `start_issued`, `running`, `stopping`, `terminal`, `in_doubt`, `cancelled`) de l’observation runtime datée. Un démarrage émis ne devient pas une exécution observée. Sans observation runtime, l’interface indique l’inconnue. Le détail relit l’identifiant réel et expose session, tentative, révision, runtime, ressources, limites, dernière observation, motif d’incertitude et résultat de nettoyage. Le modèle de consultation conserve uniquement ces champs nommés ; les commandes et métadonnées de credentials sont exclues du détail. Cette sélection d’affichage ne remplace pas la protection des réponses côté serveur. Un détail d’agent propose les workers de la page chargée dont la session ou l’identité runtime correspond exactement ; aucune relation n’est déduite des noms ou fournisseurs. L’absence de correspondance sur une page partielle ne prouve pas l’absence de worker.

La table et le détail distinguent **Autorité déclarée du lancement** (`launch.authority_id`) et **Autorité de la dernière inspection enregistrée** (`last_observation.inspection.authority_id`). Cette dernière accompagne le runtime de l’inspection (`runtime_kind`) et sa date `observed_at`, sans remplacer cette date par l’heure de lecture du navigateur. Un champ absent ou `null` reste **Inconnue** ; sans observation, aucune autorité d’inspection n’est déduite du lancement. Ces identifiants ne prouvent ni l’hôte ou le broker associé, ni une disponibilité actuelle ou un inventaire runtime complet.

Les autorités reçues sont conservées exactement comme des chaînes non vides d’au plus 256 octets UTF-8 sans caractères de contrôle. Une valeur invalide produit une erreur de contrat. Le détail affiche aussi les empreintes de l’image et du plan de lancement. L’inspection conserve ses propres valeurs de conteneur, d’image et d’empreinte du plan, avec son autorité, son runtime et sa date. Une valeur historique absente ou nulle s’affiche comme inconnue. La projection de consultation est limitée aux champs nommés. Les [guides locaux anglais](setup/local/README.md#open-the-control-view) et [français](setup/local/README.fr.md#ouvrir-la-vue-de-contrôle) décrivent cette lecture dans le parcours utilisateur.

Les quotas exposent les ressources réservées et les limites de la politique du client. Un quota peut rester retenu pour un worker incertain. Les octets exacts accompagnent les unités de mémoire lisibles. Une valeur inconnue n’est pas un quota nul ; les réservations ne représentent pas une mesure de CPU consommé.

Le relevé d’allocation utilise exclusivement les observations terminales du ledger. Les durées et produits CPU/RAM sont des chaînes décimales conservées sans conversion en nombre flottant : durée en secondes, CPU alloué en milliCPU·s et mémoire allouée en octet·ns. La provenance observée, le runtime et l’autorité fournis par la source accompagnent la période. Il affiche la méthode 1 et `billable=false`, sans prix, coût, facture ou total extrapolé à partir d’une page. L’absence d’allocation terminale laisse la durée inconnue, y compris pour un worker actif ; le signal durable d’allocation incohérente reste visible sur le worker. Un contrat incomplet, une source sans provenance observée, une méthode inconnue ou une unité invalide produit une erreur de lecture explicite.

Workers et allocations utilisent une page de 50 éléments et un curseur UUID opaque fourni par l’API, avec page suivante, page précédente et retour à la première page. Une seule page de données est conservée par vue ; la position de navigation est mémorisée pendant la session. Le résultat n’annonce aucun compte global à partir du nombre d’éléments chargés. Le focus clavier reste dans la vue lors d’une pagination et les tableaux peuvent défiler horizontalement sur petit écran.

Le détail Workers affiche l’autorité du lancement et celle liée à la dernière inspection, ainsi que les identifiants du runtime et les empreintes de l’image et du plan. Les champs absents dans une réponse ancienne restent affichés comme inconnus.

Les états chargement, vide, erreur, lecture périmée et flux déconnecté sont distincts. Chaque lecture réussie porte sa date ; une erreur ultérieure conserve les dernières données avec leur avertissement et propose « Réessayer ». Un 401/403 ferme la session et efface les collections. Les vues se chargent à leur ouverture, puis sont relues toutes les 30 secondes lorsqu’elles sont ouvertes. Les événements `control.worker.*`, `worker.*`, `quota.*` et `allocation.*` invalident les données ; leur rafraîchissement est regroupé sur une seconde avec une seule requête en vol par ressource. Aucun appel de registre n’est envoyé pour chaque événement d’une rafale. Une reconnexion invalide également les données.

Dans la vue des allocations, la conservation de la dernière page non vide est limitée à un délai de lecture reconnu sur la même page, si la lecture du quota réussit ou dépasse elle aussi son délai. Les autres erreurs et le départ de la vue retirent les lignes. Le quota et la liste portent leurs propres dates de lecture.

## Agents, provenance et couverture

Le tableau d’agents présente l’état, le fournisseur, le modèle, la provenance et la compatibilité reçus. La hiérarchie n’utilise que `parent_id` et les identifiants explicites. Elle ne déduit aucun parent à partir du nom, du modèle, du projet ou de la session. Un parent absent ou cyclique est signalé et l’agent reste visible. L’affichage imbriqué est limité à 30 niveaux ; le tableau reste disponible.

Les comptes principaux `agents` et `subagents` représentent les identités observées. Les comptes `declared_agents` et `declared_subagents`, lorsqu’ils sont fournis, sont ajoutés comme mentions séparées « + N déclarés » ; ils ne sont pas additionnés aux observations. Le détail d’un agent affiche `field_provenance` pour chaque champ renseigné, notamment modèle et tâche. La provenance globale de l’identité ne remplace donc pas celle de ses attributs. Les indications `parent_unresolved` et `hierarchy_warning` restent visibles même lorsque le collecteur a supprimé un lien parent invalide.

| Valeur technique        | Libellé français | Sens présenté                                   |
| ----------------------- | ---------------- | ----------------------------------------------- |
| `observed` (provenance) | Observé          | Mesuré ou constaté                              |
| `declared`              | Déclaré          | Fourni par un agent                             |
| `inferred`              | Inféré           | Déduit, à confirmer                             |
| `native` (couverture)   | Native           | Couverture native indiquée par la source        |
| `observed` (couverture) | Observée         | Couverture d’observation indiquée par la source |
| `generic`               | Générique        | Intégration générique indiquée par la source    |

Les badges de provenance et couverture sont distincts. Les valeurs techniques de provenance sont consultables dans le titre du badge. Aucun niveau n’est déduit de la marque d’un agent. La carte d’intégrité rappelle que le chaînage local ne protège pas contre une réécriture complète par un administrateur.

## Accessibilité et adaptation

Sur le dashboard nominatif, les destinations apparaissent dans la barre sombre. Jusqu’à 1 100 px de large, choisissez la vue dans **Changer de page**, puis activez **Ouvrir la page sélectionnée**. Au clavier, les flèches permettent d’explorer les choix avant de valider. Le titre de la destination reçoit le focus à l’ouverture. Les deux présentations reprennent les mêmes opérations autorisées par le contrôle.

Les filtres des registres parcourent la page chargée. Le Journal répartit les événements effectivement chargés après filtrage et conserve une catégorie pour les décisions non fournies. Les jauges de quota utilisent les réservations et les plafonds de la même lecture. Le registre Brokers date le bail au moment de l’évaluation du contrôle. Les valeurs et les états restent lisibles en texte avec chaque graphique.

L’interface propose une navigation sémantique, un lien d’évitement, des labels de formulaires, des états de flux annoncés, des erreurs annoncées, un focus clavier visible et des badges textuels indépendants de la couleur. Les détails utilisent un dialogue natif modal, refermable avec Échap. Le détail worker retrouve son bouton de déclenchement après une relecture du tableau pendant l’ouverture ; si la ligne disparaît, le focus rejoint le résumé de page, ou le titre de la vue lorsque le résumé n’existe plus. Les onglets de détail supportent les flèches, Début et Fin. Le tableau horizontal reste défilable dans son panneau sur petit écran, sans déborder la page. Le menu mobile fermé est retiré du parcours clavier. Les animations respectent `prefers-reduced-motion`.

Ces contrôles constituent une vérification fonctionnelle de base ; ils ne remplacent pas un audit complet WCAG avec lecteur d’écran.

## Développement et vérification

```bash
cd front
npm ci
npm test
npm run build
AGENT_SANDBOX_GATEWAY=http://127.0.0.1:8787 npm run dev
```

Vite écoute sur `http://127.0.0.1:5173` et relaie `/api` et `/healthz` vers la cible. Le port est strict pour conserver une origine de développement prévisible. `npm run preview` sert le build sur `127.0.0.1:4173` ; pour un usage complet, le serveur Rust dashboard fournit le relais de lecture.

`npm test` exécute les tests Node du client API, du modèle et du parseur SSE. Les fichiers `.mjs` importent directement les fichiers TypeScript grâce au support de Node 24 utilisé pour la validation. Node 24 est recommandé pour reproduire ces contrôles.

`npm run test:browser` exerce le bundle de production avec un serveur HTTP de fixtures isolé, limité à `127.0.0.1`. Playwright doit être disponible dans l’environnement de test, soit par résolution Node, soit dans `CODEX_PRIMARY_RUNTIME_NODE_MODULES`. `PLAYWRIGHT_CHROMIUM_EXECUTABLE` peut désigner un binaire Chromium existant. Les fixtures restent dans `front/tests/` et ne sont jamais importées par le bundle. Les captures dans `front/tests/artifacts/` sont des éléments de contrôle local, pas une démonstration de sessions Docker/Podman réelles.

Le parcours couvre le refus puis l’acceptation du jeton, le rendu d’une chaîne HTML malveillante, les détails de commande et JSON, la reconnexion avec curseur, la hiérarchie explicite, la recherche, l’export authentifié, l’absence de stockage de jeton, les thèmes, le format mobile, l’état vide et l’indisponibilité de l’API. Pour le contrôle v1, il vérifie également pagination et focus, détails réels de fixture, inconnue runtime, quotas, unités d’allocation au-delà de la précision flottante, lien explicite agent/worker, conservation des données périmées, refus d’un DTO incomplet, rafale de 200 événements et déconnexion sur 403. Ces données restent des fixtures de tests et ne qualifient pas une exécution réelle de workers.

La validation navigateur utilise un collecteur de test explicite ; elle n’atteste pas de l’exécution d’un agent réel ni d’un moteur Docker/Podman. La validation de la chaîne complète est décrite dans le dossier de validation général du projet.
