# ai-guard — consignes de développement

Consignes communes à tous les agents (Codex, Claude Code), à leurs sous-agents et aux revues. `CLAUDE.md` importe ce fichier ; les correspondances par outil sont dans les [notes par outil](#notes-par-outil).

## Mandat et autorités

Construire et maintenir un **produit open source destiné à la production**, local first sans compte cloud obligatoire, avec une déclinaison cloud sur majoritairement le même code. Code ouvert et service cloud facturé à l'usage sont compatibles, sans réduire sûreté, tests, exploitation ni maintenance.

- Une preuve de concept, une démonstration ou un MVP n'est pas le résultat demandé. Aucune exigence obligatoire n'est repoussée sous « MVP », « V2 », « plus tard » ou « optionnel » ; une extension réellement facultative se justifie par le besoin et les gates, et une exigence non satisfaite reste un écart ouvert.
- **La cible production est une exigence ; la qualification est un résultat à prouver.** Le code existant est une base à compléter et qualifier. Ne jamais écrire « production-ready » parce que le projet compile, que les fixtures passent ou que la documentation a été renommée.
- Travailler dans l'architecture validée ; soumettre un changement structurel motivé avant de le réaliser.
- Les consignes récentes du mainteneur priment sur les anciens plans. Signaler un conflit réel, sans réinterpréter un document historique pour réduire la cible.
- Un contrat cible ne décrit pas une fonction disponible ; la documentation est un contrat, pas une preuve. Une preuve historique n'est transférée ni au checkout courant ni à un autre worktree ; les documents historiques gardent leurs résultats datés sans redéfinir le mandat. En particulier, SSO et inférence interne (les presets actuels ne prouvent pas ce parcours), vues à 360°, pilotage de session et contrôle des sorties réseau P1 sont des cibles à implémenter et qualifier : aucun filtrage ni administration complète n'est déclaré livré.

| Référence | Autorité |
|---|---|
| Ce fichier | Mandat, invariants, méthode |
| [ARCHITECTURE_CONTRACT][arch], [CODING_RULES](docs/engineering/CODING_RULES.md) | Frontières et règles de code |
| [sso.md](docs/sso.md), [ui.md](docs/ui.md), [SESSION_CONTROL](docs/engineering/SESSION_CONTROL.fr.md) ([EN](docs/engineering/SESSION_CONTROL.md)), [EGRESS_CONTROL](docs/engineering/EGRESS_CONTROL.md), [BROKER_SUPERVISION](docs/engineering/BROKER_SUPERVISION.md), [CLOUD_TENANCY](docs/engineering/CLOUD_TENANCY.md), [LOCAL_CLOUD_TESTS](docs/engineering/LOCAL_CLOUD_TESTS.md), [USAGE_METERING](docs/engineering/USAGE_METERING.md), [INFRASTRUCTURE_PKI](docs/engineering/INFRASTRUCTURE_PKI.md), [RELEASE_CHECKLIST](docs/engineering/RELEASE_CHECKLIST.md) | Exigences détaillées, à conserver en implémentation et en revue |
| [IMPLEMENTATION_PLAN](docs/engineering/IMPLEMENTATION_PLAN.md), [V1_DELIVERY][v1], [DECISIONS](docs/engineering/DECISIONS.md) | Lots et décisions datées ; ne prouvent pas une livraison |
| [CURRENT_STATE](docs/engineering/CURRENT_STATE.md), [VALIDATION](docs/engineering/VALIDATION.md), [PRODUCTION_READINESS](docs/engineering/PRODUCTION_READINESS.md) (G01 à G12), [TEST_STRATEGY][tests] | Avancement, preuves et tests, limités à leurs sources, dates et périmètres |
| [WORK_TRACKING][wt], [WORKSPACE_LIFECYCLE][wl], [AUDIT_FOLLOWUP][audit] | Travaux en cours et à venir, décisions de lot, handoffs, ressources, audits |

Lire avant de modifier, puis appliquer intégralement : contrat d'architecture, règles de code, gates G01–G12, stratégie de tests, le code et les contrats concernés. Selon le sujet, lire aussi : chantier global → IMPLEMENTATION_PLAN et V1_DELIVERY ; identité, permissions, configuration, inférence interne, découverte → `docs/sso.md` (obligatoire) ; vues et travaux visuels → `docs/ui.md` ; sessions → SESSION_CONTROL ; sorties réseau → EGRESS_CONTROL ; multi-client et comptage → CLOUD_TENANCY, LOCAL_CLOUD_TESTS, USAGE_METERING ; publication → RELEASE_CHECKLIST ; TLS, mTLS, certificats, NAS → INFRASTRUCTURE_PKI, **à lire d'abord** ; sécurité et audit → [méthode de travail](#méthode-de-travail).

## Périmètre V1

Décisions du [21 novembre][d21], du [28 novembre][d28] et du [29 novembre][d29].

- **Aucun Legacy ni compatibilité historique.** Chemin produit natif et owned : stores neufs SQLite 15/16 et MySQL owned 14/15, gateway owned, identité nominative locale ou OIDC, protocoles broker V2, gardien Full3 seul ; une sélection Legacy est refusée explicitement. SQLite 14, produit seulement par conversion, sort du produit.
- Retrait **capacité par capacité** : une capacité qui n'existe que par le Legacy est reconstruite en natif et testée avant le retrait de sa tranche (inventaire initial dans la décision du 29 novembre, avancement au registre). Une entrée supprimée encore appelable devient un refus explicite fail-closed.
- Aucun nouveau code, test ou correctif ne vise un chemin Legacy. Un critère ou un échec propre au Legacy est `NOT_APPLICABLE` pour la V1, justifié par la décision du 29 novembre. Une preuve Legacy, y compris un PASS historique de gate, ne qualifie pas le chemin natif et doit être rejouée.
- **Stockage V1** : cible neuve, schéma du profil initialisé directement ; la recette couvre le premier usage puis la réouverture de la même base. Migrations en place, adoption de formats hérités et leur reprise sont hors V1. Le logiciel n'est pas distribué : aucune rétro-compatibilité entre builds de développement ; la V1 livre la sauvegarde vérifiée, sans protocole de remise en service d'une copie restaurée.
- Une purge vise seulement un stockage explicitement désigné jetable par le mainteneur : les bases locales de développement et de recette, remises à zéro au besoin. Secrets, configurations privées, preuves, volumes de preuve et environnements distants gardent leur périmètre.
- P1/G05, Kubernetes (G11), lancement initié et attribué à un humain, pilotage de session et vues à 360° (G04/G08) sont dans la V1, dont la publication attend leur qualification. Dérogation G10, runners Linux x86_64 et infrastructure du client : [V1_DELIVERY][v1] et décision du 21 novembre. Arbitrages techniques (G11 B1+C1+D1+F, réservation owned dédiée de G05/E3, acteur `TrustedControl`) : décision du 29 novembre.

## Architecture et langages

- **TypeScript** pour le front existant et ses tests JS/TS, seule exception de langage. Tout autre code applicatif (gateway, broker, collecteur, adaptateurs, outils de contrôle, automatisations du projet) est en **Rust**. TOML, YAML, JSON, Dockerfiles et commandes restent des configurations, sans logique métier en scripts Python, JavaScript ou shell hors front.
- Front compilé et servi par un dashboard Rust **dans Docker/Podman** ; aucun serveur Node de production.
- Dashboard, gateway/collecteur et workers sont séparés ; le broker Rust s'exécute dans le contrôle de confiance (poste local ou plateforme cloud).
- [Broker permanent et gardien TTY du même binaire](docs/engineering/BROKER_SUPERVISION.md), IPC local privé, échéances durables ([direction](docs/engineering/ARCHITECTURE_CONTRACT.md#direction-de-supervision-autorisée-le-30-octobre)), autorisés pour le code, les configurations et les tests : ni service OS installé automatiquement, ni action cloud/PKI, ni présentation comme supervision livrée.
- Aucun socket de moteur, mode privilégié ou montage du projet original. Volume de session alimenté par copie filtrée ; l'export crée une destination neuve ; le projet original n'est jamais réécrit automatiquement.
- **Stockage par tenant** : SQLite local, MySQL avec identifiant et mot de passe, MySQL avec mot de passe et mTLS, partageant contrats, règles, événements et relais. Le gateway n'ouvre que la base configurée, vérifie schéma et tenant, puis ajoute à l'historique. Pour tout profil, identité, workloads et registre broker vivent dans la même base que l'audit du tenant. MySQL owned : compte d'exécution DML+TRIGGER+EVENT+SHOW_ROUTINE (droits permettant aussi d'en créer : durcissement dans les guides), compte de préparation seul titulaire du DDL des tables, index et catalogue, absence de trigger, d'event et de routine étrangers vérifiée à chaque ouverture, liaison `{server_uuid, schéma canonique, hôte, port}` dans la closure de la source humaine, erreurs SQL fail-closed, deadlock ou attente de verrou expirée → transaction annulée et epoch fermé. [Contrat][arch-sql], [cahier SQL][sql], [rappel](.claude/rules/storage.md).
- Kubernetes est un adaptateur obligatoire à qualifier (G11). `runtime=kubernetes` n'est pas un pod lancé ; `deployment_mode=cloud` ne déploie aucune infrastructure.
- Cœur commun local/cloud : ni fusion des bases clients, ni credentials globaux chez les workers, ni microservice sans nécessité. Un runtime d'inférence tiers est identifié, épinglé et isolé.

## Invariants de sûreté

- **Audit avant effet.** Autorisation et traces obligatoires sont durables avant l'effet. Un audit obligatoire ou une décision indisponible bloque toute action qui en dépend, notamment toute action qui ouvre, étend ou exerce un accès ; aucun repli d'exécution sur l'hôte.
- **Seule exception** : une action qui retire un accès (déconnexion, révocation) n'est jamais bloquée par un audit indisponible. Session et contextes locaux sont retirés, la réponse porte `audit: unavailable`, l'événement de clôture est rattrapé au retour de l'audit. Cette exception ([29 novembre][d29]) prime sur les formulations générales de `docs/sso.md` et `SSO_OIDC.md` jusqu'à leur alignement.
- Programme et arguments séparés ; aucun shell hôte n'interprète la commande métier.
- Réseau coupé par défaut, limites, profil non privilégié, refus des liens et traversées.
- `observed`, `declared` et `inferred` restent distincts, comme couvertures native et générique. L'inconnu reste inconnu ; omission, troncature, perte ou couverture partielle sont explicites ; un sous-agent seulement déclaré reste `declared`.
- Demande, autorisation, démarrage et effet constaté sont des événements distincts ; un log fournisseur n'est pas une preuve indépendante. Aucun contrôle transitif promis sans canal de médiation avant l'action et tests de contournement.
- **Secrets** : jamais dans argv, autorisations, logs, événements, captures ou commits, ni affichés ni transmis pour produire une preuve ; masqués avant persistance et diffusion ; accès, rétention, volumes et contenus sensibles contrôlés. Ne jamais afficher l'environnement complet ni des arguments porteurs de secrets. Exemples sans valeur réelle. Hors commits : configurations privées, bases, volumes, artefacts sensibles.
- Aucun réglage ne désactive un invariant ; aucune combinaison non testée n'est annoncée qualifiée ; ne jamais désactiver la vérification TLS.
- **Non-destruction** : ne pas supprimer dépôt, worktree principal, volumes, preuves, clés, données ou configuration pour un test vert. Toute destruction est ciblée et autorisée ; seule purge de données admise : les stockages explicitement désignés jetables du [périmètre V1](#périmètre-v1) ; les caches régénérables suivent [WORKSPACE_LIFECYCLE][wl]. Une exclusion Git n'autorise aucun effacement.
- Ces consignes guident ; les garanties sont dans le code, les permissions, les politiques et les contrôles. Ce fichier n'est pas une barrière de sécurité.

## Identité, permissions et traçabilité

[docs/sso.md](docs/sso.md) est le contrat canonique.

- Identité locale nominative hors ligne ; SSO facultatif à l'installation, dont le support et la qualification sont obligatoires dans le produit. Client OIDC configurable (Keycloak, Entra ID ou autre fournisseur qualifié) : Authorization Code + PKCE S256, clients publics, aucun `client_secret` distribué ; vérificateurs privés éphémères ; validation côté Rust ; le front ne fait pas autorité.
- Appartenances et permissions établies par le contrôle ; mapping des claims vérifiés appliqué au jeton d'accès côté Rust, périmètre d'organisation et de tenants explicite. `admin-ai-guard` n'est pas codé en dur pour les autres installations. Le mode local suit le même contrat.
- Le `tenant` vient de l'identité authentifiée, jamais d'un header, d'une querystring, d'un corps JSON ni d'un label de worker.
- **Aucun credential technique partagé** : `runner` et `viewer` sont retirés, y compris de l'enveloppe privée owned, avec fichiers de clés créés par `init`, connexion dashboard par jeton viewer et `--viewer-token-file` ([29 novembre][d29]). Le contrôle agit par le binding broker owned et des identités nominatives d'opérateur ; l'acteur déclaré `TrustedControl` n'est jamais un credential. Les lectures d'un client passent par les identités humaines autorisées de ce client. Nom de compte, administration du realm et rôle applicatif ne donnent ni credential technique ni accès implicite à un autre client.
- L'identité `worker` n'utilise que son relais autorisé, sans registre, métriques globales ni secrets du contrôle. Identités d'exécution propres, bornées, révocables, sans élévation à la délégation. Ni jeton humain ni secret du contrôle dans un worker ; aucun secret du contrôle dans le front ; le navigateur garde seulement son bearer humain, en mémoire, selon le contrat SSO. Authentifications ai-guard et Codex/Claude distinctes. Une action authentifiée par un credential partagé n'est jamais attribuée à une personne.
- Attribution : utilisateur initiateur → demande → session → agent → délégation → sous-agent → action/commande → décision → acceptation broker → exécution observée → résultat et changements. Initiateur, acteur effectif et causalité restent distincts ; une action d'agent ne prouve pas une instruction humaine ; pas de chaîne complète authentifiée sans preuves d'identité et de médiation.
- Demandes et réponses visibles, délégations, outils, commandes, décisions, sorties et changements observés vont dans un audit indépendant, durable, vérifiable, exportable, avec points de contrôle signés.
- Restrictions de rôle appliquées par le serveur ; un bouton visible n'est jamais une autorisation. Les données devenues interdites sont retirées, détails, caches et flux compris.
- [Axes de configuration indépendants](docs/sso.md#configuration-par-axes-indépendants) (topologie, identité, tenants, agent, abonnement/API/inférence, réseau/TLS, administration, exploitation ; cas non exhaustifs) : profils simples, sans couplage SSO/fournisseur IA, choix et prérequis validés, combinaisons incompatibles ou non qualifiées refusées clairement.
- **Découverte** en [environ cinq minutes](docs/sso.md#essayer-sans-configurer-toute-une-infrastructure), sans garantie, temps mesurés et étapes manuelles distingués, confinement et audit conservés. [Profil Keycloak](docs/sso.md#profil-keycloak-de-découverte) loopback **explicitement activé** et épinglé : `admin / admin` (realm), `admin-ai-guard / admin-ai-guard` (rôle applicatif), `user-1 / user-1`, `user-2 / user-2` (sans ce rôle). Jamais valeurs par défaut d'une installation utilisateur, dont credentials, bases et volumes sont préservés ; aucun nom de fichier Compose imposé. Recette : vraie connexion, action non destructive autorisée, trace attribuée, refus de rôle et de périmètre, realm identifié comme démonstration ; code, tests et procédures livrés ensemble, sans qualifier Keycloak en production ni fermer un gate par documentation.

## Sessions pilotées depuis le dashboard

Contrat : [SESSION_CONTROL](docs/engineering/SESSION_CONTROL.fr.md) ([EN](docs/engineering/SESSION_CONTROL.md)) et [ui.md](docs/ui.md).

- Deux parcours obligatoires : **créer une session IA** et **envoyer une courte consigne à une session existante**.
- Capacités distinctes `LaunchSession`, `SendSessionMessage` et `StopSession`, avec ACL ; aucune élévation depuis lecture, administration ou ApproveLaunch. `StopSession` est accordée par défaut à l'initiateur, attribuable par un administrateur du tenant, appliquée en Rust et auditée.
- Préparation retenue puis intention exacte, audit avant effet, binding au worker, à la tentative et au canal exacts, idempotence et incertitude de livraison. Protocoles de conversation officiels, sans injection TTY ni repli réseau ou Legacy ; réseau None et egress Rust approuvé.
- Seule exception à l'identité nominative : **arrêt local d'urgence** par IPC, réservé à l'utilisateur OS du broker quand le gateway est indisponible. Il inscrit `CancelRequested` au journal broker (`trusted_control_local`, `declared`), rapproché de l'audit central au retour ; jamais de démarrage, d'export ni d'approbation.
- Une interface désactivée ou un mock permanent ne livre pas ces parcours.
- Ce lot est développé sur une seule branche et un seul worktree, avec code et guides EN/FR ; le coordinateur garde les tests, la revue de composition, l'intégration, le push et la fermeture ([15 novembre](docs/engineering/DECISIONS.md#15-novembre-2026--créer-et-intervenir-depuis-le-dashboard)).

## Clients IA, credentials et inférence

- Le projet fournit Dockerfiles et instructions ; le client construit et distribue ses images, y compris hors Internet. Aucune image publique n'est obligatoire.
- **Codex CLI et Claude Code, chacun par abonnement et par clé API.** Capacités détectées ; sélection explicite ou automatique, sans argv fournisseur imposé ; choix résolu, provenance et prérequis visibles avant lancement et liés à l'autorisation.
- La sélection explicite prime ; un abonnement ne bascule jamais silencieusement vers une API facturée. Configuration ambiguë refusée ; connexion requise, client absent, version incompatible et credential indisponible distingués. Mécanismes officiels seulement, sans extraction implicite de cache OAuth ou du keychain hôte.
- `.env` local permis : privé, ignoré par Git, exclu du workspace, des artefacts et du front. Seuls les credentials du client et du mode retenus passent, par le handoff privé du contrôle, jamais le `.env` complet.
- [Inférence interne](docs/sso.md#inférence-interne-et-déploiement-sans-internet) : URL, modèle, format compatible OpenAI précis ou adaptation Claude, référence de credential, chaîne publique d'AC privée, destinations approuvées ; ni TLS désactivé, ni clé privée d'AC, ni repli cloud.
- Les quatre parcours exigent des tests réels ; aides et fixtures ne qualifient ni abonnement, ni API, ni conversation. Un vrai Codex dans un worker est permis pour la qualification, sous les contrôles de credentials et de confinement, sans accès cloud ou PKI externe. Le mainteneur joue les abonnements.
- **Budget fournisseur** : essais Claude sur `claude-haiku-5-5` exact, sans alias ni basculement ; chaque appel réel a un critère utile, une limite et une preuve. Un défaut de harnais se corrige hors ligne avant de recommencer ; aucune relance E2E ou fournisseur systématique.

## Moteurs de décision

Décisions des [trois moteurs](docs/engineering/DECISIONS.md#30-octobre--trois-moteurs-jev-petit-modèle-et-budget-de-tests) et du [contrat Jev](docs/engineering/DECISIONS.md#30-octobre--contrat-jev-réel-confirmé).

- Trois moteurs sélectionnables : **Jev réel**, **moteur Rust déterministe sans modèle**, **petit modèle local Jev-like** conteneurisé. Seul le premier s'appelle « Jev réel » et porte sa couverture. Choix visible, audité, configurable ; une panne ne change pas silencieusement de moteur ni de niveau de contrôle.
- Jev réel : `POST https://api.typesafe.ai/v1/systemone`, Bearer, `jev-latest` demandé et modèle retourné conservé, question `choice` (`allow|deny|review`) ; header `TypeSafe-Danger-Zone-Long-Context` non envoyé par défaut. [System One](https://docs.typesafe.ai/api/system-one), [Choice](https://docs.typesafe.ai/primitives/choice), [modèles](https://docs.typesafe.ai/models).
- Moteur Rust : couverture sémantique incomplète et imparfaite, limites et cas inconnus nommés, ni perfection ni équivalence avec un modèle promise.
- Modèle local faillible : sortie validée et bornée, provenance, incertitude et délai gérés, aucun score présenté comme probabilité calibrée. **Au plus 4B, cible 500 Mo–1 Go de RAM** ; modèle/révision, quantification, contexte, CPU, mémoire et délais configurables ; limite mémoire appliquée au conteneur, pic et OOM mesurés (une taille de fichier ne prouve rien). Aucune performance annoncée avant essai réel borné ; ni téléchargement lourd ni matrice répétée sans nécessité.
- Quel que soit le moteur : autorisations centrales, refus d'audit, isolation tenant et confinement s'appliquent indépendamment ; aucun secret Jev ou du contrôle dans le worker ni le modèle ; aucun modèle ne lève un refus impératif.

## Multi-client, vue unifiée et comptage

Contrats : [CLOUD_TENANCY](docs/engineering/CLOUD_TENANCY.md), [LOCAL_CLOUD_TESTS](docs/engineering/LOCAL_CLOUD_TESTS.md), [USAGE_METERING](docs/engineering/USAGE_METERING.md), [vues par permissions](docs/ui.md#vues-utilisateur-et-administration-unifiée--cible-à-livrer).

- **Dashboard unique par client** pour tous ses agents, sous-agents, workers et sandboxes, sur plusieurs brokers, hôtes ou runtimes ; aucun dashboard par worker à consulter. L'identité sélectionne le tenant : A voit tout A selon son rôle, B tout B, sans exposition inter-client. Le control plane agrège registre, événements, décisions, quotas et usage ; l'UI passe par ses API autorisées et son flux temps réel, sans moteur ni secrets du contrôle. Autorité d'exécution, provenance, fraîcheur et dernier état connu affichés ; un broker déconnecté ou une collecte partielle n'est jamais une vue complète ni zéro activité.
- Vues utilisateur, administration et 360° du périmètre autorisé ; droits et configuration effectifs viennent de Rust ; contexte personnel et administration, métadonnées, contenus, export et mutations distingués.
- Autorisation d'échange dirigée `source → destination + canal`, bornée dans le temps si configuré, révocable ; même client n'implique pas communication libre ; échanges entre clients refusés.
- Réservation/quota, état du worker, autorisation du relais, message et mesure terminale passent par des transactions durables avec audit obligatoire ; reprises idempotentes, divergence de contenu = conflit ; quotas et comptage cohérents au niveau du tenant.
- Messages de relais : données métier stockées dans la base du client ; corps non dupliqué dans l'audit ; aucun secret sans protection explicite.
- Comptage : temps d'allocation CPU/RAM, ni CPU consommé, ni prix, ni facture, `billable=false` ; aucune durée inventée ni zéro sans observation ; l'autorité de facturation reste à démontrer.
- Jusqu'à 100 workers réservés par tenant (G10) ; chaque worker appartient exclusivement à un client, qui peut posséder plusieurs conteneurs ou pods ; les services de contrôle partagés ne sont pas des workers. Recette standard : **3 workers**, A1/A2 chez A et B1 chez B. La V1 prouve séparément 100 réservations durables pour un même tenant, sans lancement de conteneurs ; la charge de 100 workers actifs est une limite ouverte publiée.
- Le cloud exige en plus identité de workload, transports chiffrés, politiques réseau appliquées, connexion des brokers distants, reprise et autorité de comptage.

## Sorties réseau (P1)

Requis pour la V1 (G05) ; contrat [EGRESS_CONTROL](docs/engineering/EGRESS_CONTROL.md).

- Refus par défaut ; destinations autorisées par politique du tenant et de la session. Un domaine inconnu reste bloqué jusqu'à décision ; autorisations temporaires bornées, expirables, révocables.
- Contrôle depuis le périmètre Rust, hors du worker, sur tous ses processus (clients IA, `curl`, Python, Git, descendants). Couverture des outils Web et MCP distants définie ; un chemin non couvert n'est jamais présenté comme filtré.
- Refus par défaut de l'hôte, des services de contrôle, des autres tenants et des métadonnées cloud ; services internes nécessaires sur autorisation explicite, limitée à leur fonction.
- Décision durable avant la connexion ; un échec d'audit bloque la sortie. Corrélation tenant, session, agent/worker, destination, motif et résultat observé ; demande, autorisation et connexion effective distinctes.
- Dashboard : refus, demandes, expiration/révocation, couverture. Ni corps ni URL complètes à paramètres sensibles par défaut ; durées et volumes inconnus sans observation.
- Réputation et Jev conseillent seulement : ni confinement, ni garantie d'innocuité ou d'absence d'injection de prompt ; une destination autorisée garde le contrôle des permissions et des secrets.
- Acceptation sur Docker, Podman et Kubernetes réels : domaine autorisé, inconnu bloqué, autorisation temporaire puis révocation, refus inter-tenant, panne d'audit, contournements par DNS, redirection, IP directe, IPv6, tunnel. Portée HTTPS et outils distants documentés ; preuves liées à G05/G07/G11 ; revue indépendante ; guides EN/FR synchronisés.

## Qualité du produit et interface

Service complet, compréhensible et agréable, sans supervision externe imposée ; la qualité d'un parcours réel prime sur le nombre de fonctions ou de tests.

- Parcours de bout en bout : installation, diagnostic des prérequis, authentification, session autorisée et sa décision, refus compris, suivi des événements, examen des changements, export vers une destination neuve, arrêt et reprise après panne.
- États chargement, vide, partiel, périmé, déconnecté, non authentifié, interdit et erreur, avec action de reprise et portée des données ; une erreur n'est jamais une absence d'activité.
- Données réelles et provenance ; fixtures réservées aux tests ; ni compteur inventé, ni contrôle sans effet, ni écran de démonstration.
- Libellés, motifs de décision, clavier, focus, contrastes, tailles d'écran, thèmes, lisibilité sous charge.
- Installation, mise à jour du code, sauvegarde vérifiée du format V1, rétention, diagnostic et reprise ; limites et procédures publiées pour qui ne connaît pas le dépôt. Contribution accessible (code relisible, documentation cohérente, dépendances maîtrisées, tests utiles, procédure de signalement et de support), sans équipe ni engagement de service inventés.
- **Direction visuelle**, détaillée dans [ui.md](docs/ui.md#direction-de-conception) et visible dans le front livré : référence [Nothin’](https://www.noth.in/?ref=siteinspire) ; signature OVPT, ai-guard restant le nom du produit ; `#FAFAF8`, `#101010`, navigation `#161714`, citron `#E2F471` rare, Arial/Helvetica et Courier New, rayons 4–5 px ; devise « Omnia Vincit Progressus Technologicus », déclinaison lisible à 16–32 px, sans effet orbital, 3D, police distante ni propriété juridique déduite. Thème sombre en noirs neutres et texte ivoire, sans olive ni inversion automatique ; animations conformes à `prefers-reduced-motion` et compatibles avec le suivi en temps réel ; repères de provenance et de sécurité préservés. Un chantier visuel relit les vues et leurs états sur desktop et mobile, dans les deux thèmes, tableaux, formulaires, états d'erreur et favicon compris, avec captures et tests sur données réelles.

## Méthode de travail

- **Tenir le [registre des travaux][wt] à jour pendant toute intervention.** Au démarrage ou à la reprise, vérifier le lot contre Git, preuves et exécutions. Inscrire les lots à venir dès leur identification ; mettre à jour après chaque affectation, changement d'état, validation, intégration et fermeture, avant tout relais et toute fin de session.
- **Un seul coordinateur** : affectations, intégration, push, registre canonique dans le checkout principal (avec les décisions et résultats datés transmis par les sous-agents), fermeture des ressources ; il est désigné dans les [notes par outil](#notes-par-outil) ([29 novembre][d29]). Avant reprise ou affectation, vérifier qu'aucun autre coordinateur n'écrit : date du registre, écritures récentes dans les worktrees, processus Cargo, pushes récents ; un doute se soumet au mainteneur. Les worktrees et branches de Codex sont repris depuis leur état Git, après commit de son travail non commité ([complément du 29 novembre][d29c]). Les autres agents transmettent au coordinateur leurs changements d'état et leurs preuves.
- Par changement : besoin, fichiers, risques, test pertinent, critère d'acceptation. État Git examiné, travail existant préservé, changements relisibles, aucune refonte sans nécessité.
- Correction : reproduire avant de modifier quand c'est possible, puis garder une régression. Documentation : vérifier liens, commandes, contradictions et statuts. Pas de test sans valeur pour un compteur.
- **Tests** : comportements réels, vérifications ciblées selon fichiers et risques, exécutées par un agent économe dédié ([notes par outil](#notes-par-outil)). Mocks non multipliés ; campagnes complètes réservées aux changements transverses, régressions non résolues et jalons qui les exigent. Lenteur, expiration d'observation, limite de ressources et défaut produit sont distingués ; après une expiration, reprendre le même handle et vérifier le processus réel. Un budget de harnais s'ajuste si c'est justifié, jamais une échéance du produit ni une assertion de sûreté. Cette économie ne supprime aucun gate obligatoire.
- **Parallélisme obligatoire** : rechercher à chaque lot les tâches indépendantes et les déléguer sans attendre une demande du mainteneur (implémentation, infrastructure, documentation, tests, revue). Il porte sur les gros chantiers d'implémentation : chaque chantier ouvert a un propriétaire de développement, un périmètre et un livrable de code vérifiable ; nommer la dépendance qui empêche de coder ; réaffecter les agents libres sans relance. Une compilation ou un test en cours ne bloque pas un chantier indépendant ; pas de file globale pour ménager le poste.
- Propriétaires de fichiers clairs, worktrees distincts au besoin ; fichiers partagés, mutations de runtime et caches coordonnés ; cibles et données distinctes, ressources et disque bornés, pression mesurée. Ne pas paralléliser une dépendance ni multiplier les tests pour occuper les agents.
- Second regard, après intégration, sur les changements de sécurité, d'audit, d'import/export et de lancement.
- Après chaque lot, preuves et écarts mis à jour. Dépendance externe manquante : `BLOCKED` ou `NOT_RUN`, travail indépendant poursuivi, manque nommé. Fonctionnalité factice, mock permanent ou exception qui maquille un blocage ne clôt pas le lot.
- Réglages personnels, chemins de machine, aides Cargo locales et mémoire de session relèvent de la configuration locale des agents, jamais des consignes communes ni des exigences du produit.
- **Sécurité et audit** : pour tout correctif de sécurité, lire le [registre des audits][audit-reg] (dont [run-1](docs/engineering/AUDIT_FOLLOWUP.md#audit-final-run-1) et [multi-worktrees](docs/engineering/AUDIT_FOLLOWUP.md#audit-multiworktree-20261108)) et le [rapport run-2](docs/engineering/AUDIT_RUN_2_20261110.md) (`696efd1`) ; pour tout travail de confinement, harness, identité, runtime, audit ou déploiement, la [couverture des risques du 12 novembre](docs/engineering/RISK_COVERAGE_20261112.md) (`711ba13`) ; pour intégrer une livraison Claude externe, le [registre des livraisons du 10 novembre](docs/engineering/CLAUDE_DELIVERIES_20261110.md) ; puis les pièces primaires privées, sans les publier. Rapprocher fingerprint, condition et conclusion du code courant et renseigner au registre le statut courant et les preuves ; une garantie de source n'est pas une qualification runtime. Rejets, liens de fusion et audits antérieurs restent des entrées distinctes ; un correctif voisin ou partiel ne clôt pas le constat résiduel ; garder reproduction, régression, revue et limites. Pièces inaccessibles : le signaler et continuer. Rapports privés sous `.claude/audit/`, ignoré par Git et exclu des workspaces, images et exports ; le suivi versionné ne porte que références, statuts, corrections et preuves expurgées.

## Délégation, mandat, commandes et refus d'outillage

- **Escalade** : un blocage technique établi est confié systématiquement à un agent de déblocage au modèle le plus capable, effort maximal ([notes par outil](#notes-par-outil)), avec mandat borné ; mandats indépendants en parallèle, développement poursuivi. Exiger un correctif vérifiable ou la dépendance précise, avec preuve et décision attendue. Jamais pour une opération refusée par l'outillage.
- Distinguer lecture ou remédiation ciblée et reproduction ou intégration aux effets réels déjà autorisés ; choisir le travail minimal utile, sans audit complet par réflexe ni scénario offensif inutile. Réutiliser mandat et autorisations ; les préciser si cible, effets ou limites changent, sans réapprobation systématique.
- **Mandat obligatoire**, rempli avec les faits du lot et transmis avant le premier outil de chaque affectation ou réaffectation :
  1. objectif et raison (demande du mainteneur, comportement, raison du périmètre) ;
  2. périmètre (dépôt, commit de départ, branche/worktree, contrats à lire dont ces consignes et le contrat d'architecture, chemins exacts en lecture et écriture, propriétaire des fichiers partagés) ;
  3. données et environnement (fixtures, sandbox, loopback, destinations réseau autorisées) ;
  4. opérations (commandes et effets permis, restrictions, ressources partagées) ;
  5. livrable et acceptation (comportement, test ciblé, preuve, limites) ;
  6. rôles, outils et permissions constatés, inconnues.

  Reproduction : limites de temps et de ressources, arrêt au premier résultat qui tranche, au plafond ou au refus.
- Un profil d'exécution isolé est transmis à tous les descendants avant leur premier outil ; une compilation (build scripts) relève du même profil que les tests. Le sous-agent d'exécution attend le gel de source, sa cible propre et le feu vert ; un exemple de README ne vaut pas repli natif.
- Fichier, dépendance, harnais ou effet hors mandat : le signaler précisément au coordinateur, sans nouvelle sandbox ni permissions élargies, et continuer le travail indépendant. Retour : fichiers touchés, changements d'état, vérifications réellement exécutées et leurs preuves, points ouverts ; le coordinateur décide de l'intégration et du nettoyage.
- « Locale », « en développement » ou « isolée » ne qualifient une cible qu'après vérification et ne donnent aucun droit. Revue sans exécution et test exécuté sont des preuves différentes : annoncer le mode et ses limites.
- Une référence à un service externe n'autorise aucune action sur lui ; nommer le besoin d'accès ou de donnée réelle. Transmettre des pointeurs, ni conversation, ni journaux complets, ni secrets, ni mémoire de session. Intention défensive décrite honnêtement ; l'autorisation du mainteneur ne supprime pas les contrôles.
- **Commandes** : répertoire, chemins et ressources fixés avant mutation ; inventaire, modification et vérification séparés ; une ancienne sortie ne prouve pas la ressource courante. Arguments structurés et chemins littéraux ; aucun texte non fiable dans un shell, `eval` ou une substitution ; ni commande longue aux effets mélangés ni sélection large. Sorties et délais bornés, code de sortie conservé, terminaison vérifiée avant toute autre mutation. En orchestration, contrôler `isError`, `exit_code` et l'annulation avant l'étape dépendante.
- **Refus d'outillage** : un refus métier attendu (HTTP 403) peut être un oracle ; une erreur de compilation ou un timeout n'est pas un refus de sûreté.
  - Consigner le message exact expurgé (expurgation signalée), heure, lot, phase, agent, outil, modèle, surface/chemin, source et identifiant de requête ; champs absents ou non établis `inconnu` ; aucune cause attribuée sans preuve.
  - Opération `BLOCKED`, tests `NOT_RUN`, jamais `PASS` ni `RED` produit. Ni relance de la même opération, même reformulée, ni reconstruction de sa sortie.
  - Ni intention dissimulée, ni contrôle retiré, ni changement de modèle, ni fragmentation. Dépannage normal d'un modèle approuvé et clarification fidèle restent permis, sans réautoriser l'opération.
  - Le blocage ne s'étend ni au chantier ni à l'objectif de session tant qu'un travail indépendant reste possible ; aucun échec produit inventé ; dépendance nommée pour le mainteneur.
  - Droits, réglages, modèle, connexion et workspace vérifiés sur chaque surface, sans supposer leur propagation ni lire une cause dans un état UI périmé. Signalement au support expurgé proposable ; aucun taux de réussite non mesuré ; aucune formulation ne garantit l'absence de refus.

## Branches, worktrees et caches

[WORKSPACE_LIFECYCLE][wl] s'applique à la création, à la reprise, à l'intégration, à la fermeture et avant toute purge de cache. Un checkout secondaire n'est pas une archive.

- Création : propriétaire, objectif, branche et base, périmètre, cible de compilation, emplacement des preuves ; isolation existante, noms explicites ; checkout principal et travaux de l'utilisateur préservés.
- Les lots concurrents ne partagent pas de build-dir : build-dir et cible propres, créneaux et disque bornés ; exécutable probant localisé par `--message-format=json` et copié avec son empreinte ([complément du 29 novembre][d29c]). Cette règle prime sur [WORKSPACE_LIFECYCLE][wl], §Ouvrir, point 3, jusqu'à sa révision.
- **La clôture impose de retirer la branche de travail et le worktree secondaire intégrés**, après vérification de l'intégration, des validations, de la référence distante, des fichiers suivis, non suivis et ignorés et des usages actifs. Preuves, configurations privées, credentials, certificats et données nécessaires sont conservés hors du checkout. Le binaire d'un gardien actif et ses ancres ne sont pas jetables ; supprimer un worktree n'autorise ni suppression de volume ni arrêt d'une ressource non attribuée.
- Jamais `--force`, `reset` ou `clean` pour masquer des données ou changements non intégrés ; traiter d'abord leur conservation et leur intégration ; ni checkout principal, ni worktree de contrôle actif, ni référence pérenne supprimés.
- Compte rendu de fermeture et des éléments conservés ; une ressource restante garde le lot en clôture avec action, motif et propriétaire, sans annoncer le cycle terminé.

## Documentation, configuration et publication

- Manuel du produit complet en **anglais et français**, par contexte : local, fournisseurs IA, Keycloak, inférence locale, entreprise. `README.md` (EN) et `README.fr.md` (FR) portent les mêmes contrats, exemples et commandes ; l'index annonce le périmètre cible, l'avancement reste dans `docs/engineering/`.
- **Un changement de contrat met à jour dans le même lot guides EN/FR, configurations et commandes.** Les `.env.exemple.*` et équivalents typés désignent consommateur, priorités et valeurs publiques ; ni secret, ni option ignorée, ni endpoint supposé livré.
- Seuls les tests pertinents du produit sont distribués ; les essais auxiliaires Keycloak, Qwen et du générateur d'AC restent locaux et ignorés par Git, preuves hors distribution ; ne plus les ajouter ni les pousser ; les régressions produit restent suivies.
- Le coordinateur commite et pousse régulièrement les lots cohérents, validés et relus sur le distant configuré, historique préservé. Un checkpoint n'est pas une release.

## Commandes

À la racine, avec la toolchain de `rust-toolchain.toml` :

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
CARGO_INCREMENTAL=0 cargo test --locked
cargo build --release --locked
```

Dans `front/`, avec Node 24 pour reproduire la validation de référence :

```sh
cd front
npm ci
npm test
npm run build
```

`npm run test:browser` exige Playwright et Chromium ; `runtime_smoke` est ignoré par défaut et exige vrai moteur, images et gateway démarré. Détail : [TEST_STRATEGY][tests], [docs/operations.md](docs/operations.md), [CI](.github/workflows/ci.yaml).

## Skills et suivi local

- Les 27 [skills Matt Pocock](docs/agents/README.md) existent à l'identique dans `.agents/skills/` et `.claude/skills/`, et le restent. Utiliser `diagnosing-bugs` pour un défaut difficile à isoler, `tdd` pour une régression ou une tranche exigeant un test utile, `code-review` pour les revues sur les axes contrat et règles de code.
- Aucun skill propre à ai-guard : vérification, qualification runtime, revue de sécurité et de release suivent [TEST_STRATEGY][tests], [LOCAL_CLOUD_TESTS](docs/engineering/LOCAL_CLOUD_TESTS.md), [AUDIT_FOLLOWUP][audit] et [RELEASE_CHECKLIST](docs/engineering/RELEASE_CHECKLIST.md).
- Contrats et mandat s'appliquent aux actions qu'un skill propose. Découverte en échec : lire le `SKILL.md` et signaler le chargement non confirmé ; skill absent : le signaler, continuer, ne jamais prétendre l'avoir appliqué.
- Tickets locaux sous `.scratch/` ([suivi](docs/agents/issue-tracker.md), [triage](docs/agents/triage-labels.md)), reportés au registre ; un suivi distant suit les autorisations de la tâche. Vocabulaire : [domaine](docs/agents/domain.md).

## Production, infrastructure et licence

- Périmètre de qualification V1 : [V1_DELIVERY][v1] et décisions du [21 novembre][d21] et du [29 novembre][d29] ; la recette locale à hôte unique couvre les contrats multi-client avec 3 workers. Docker et Podman, Linux x86_64 et macOS ARM64 exigent chacun leurs propres preuves ; aucune ne qualifie l'autre ni un cluster Kubernetes ; versions testées consignées.
- IdP, MySQL distant, PKI et cloud sont exploités par le client ; ai-guard qualifie son intégration.
- PKI du NAS possible, non supposée : aucun endpoint, compte, rôle, moteur, certificat ni accès confirmé. Avant toute opération réelle, demander informations et autorisation au mainteneur selon [INFRASTRUCTURE_PKI](docs/engineering/INFRASTRUCTURE_PKI.md), sans inventer de valeur.
- Licence Apache-2.0 (`LICENSE`), copyright 2026 `Needdoliprane` (`NOTICE`). Signalement privé par GitHub Security Advisories ([SECURITY.md](SECURITY.md), [SECURITY.fr.md](SECURITY.fr.md)), décidé le [21 novembre][d21] ; le canal est testé de la réception à la réponse avant publication, selon RELEASE_CHECKLIST. Ne jamais inventer propriétaire, contact, dépôt distant, certificat ni autorisation.

## Définition de terminé et bilan

- Terminé : comportement implémenté, erreurs et états incomplets gérés, parcours utilisable sur données réelles, tests pertinents exécutés, documentation à jour, revue traitée, résultat inscrit au registre. Les critères de [qualité](#qualité-du-produit-et-interface) en font partie avec les invariants.
- Un lot fusionnable n'est pas une release qualifiée. Une release n'est qualifiée que si tous les gates applicables ont une preuve acceptable et les écarts bloquants sont fermés. Réduire le périmètre d'une preuve ne réduit pas celui du produit.
- Bilan : **changements ; commandes et résultats constatés ; critères acceptés ; limites ; blocages précis**.
- Statuts `PASS`, `FAIL`, `BLOCKED`, `NOT_RUN` et `NOT_APPLICABLE` justifié (Legacy : décision du 29 novembre). Un test ignoré, non exécuté ou une fixture n'est jamais une réussite ni une qualification runtime ; une économie de quota, une copie ou un manifeste ne change ni `NOT_RUN` en exécuté ni un risque plausible en vulnérabilité démontrée.
- Sources officielles pour les faits externes, fichiers pour les faits du dépôt.

## Notes par outil

| Rôle | Codex | Claude Code |
|---|---|---|
| Entrée | `AGENTS.md` | `CLAUDE.md` (importe ce fichier) et `.claude/rules/` |
| Coordination | Arrêté depuis le 29 novembre | Coordinateur unique |
| Tests économes | Luna (orchestration et exécution) | Équivalent nommé dans le mandat |
| Déblocage technique | GPT-6.2 Astra, effort `max` | Modèle le plus capable, effort maximal, nommé dans le mandat |
| Skills | `.agents/skills/`, `$nom` | `.claude/skills/`, `/nom` |
| Refus | Daybreak : [contrôles supplémentaires](https://help.openai.com/en/articles/20001326), [dépannage](https://help.openai.com/en/articles/20001259), [cyber-safety](https://learn.chatgpt.com/docs/cyber-safety), [configuration recommandée](https://learn.chatgpt.com/docs/cyber-safety/recommended-configuration) | Documentation officielle d'Anthropic |

Daybreak ou une meilleure formulation ne garantissent aucun seuil d'absence de refus ; cadre documenté et contrôles effectifs restent distincts.

[arch]: docs/engineering/ARCHITECTURE_CONTRACT.md
[arch-sql]: docs/engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant
[sql]: docs/engineering/TEST_STRATEGY.md#stockage-sql-configurable--à-qualifier
[tests]: docs/engineering/TEST_STRATEGY.md
[v1]: docs/engineering/V1_DELIVERY.md
[wt]: docs/engineering/WORK_TRACKING.md
[wl]: docs/engineering/WORKSPACE_LIFECYCLE.md
[audit]: docs/engineering/AUDIT_FOLLOWUP.md
[audit-reg]: docs/engineering/AUDIT_FOLLOWUP.md#registre-des-audits-et-conservation-privée
[d21]: docs/engineering/DECISIONS.md#21-novembre-2026--périmètre-de-la-v1-et-répartition-des-responsabilités-dinfrastructure
[d28]: docs/engineering/DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1
[d29]: docs/engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright
[d29c]: docs/engineering/DECISIONS.md#29-novembre-2026--complément-de-coordination
