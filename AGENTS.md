# ai-guard — consignes de développement

## Mandat

Construire et maintenir un **produit open source destiné à la production**, local first, avec une déclinaison cloud utilisant majoritairement le même code. Une preuve de concept, une démonstration et un MVP ne constituent pas le résultat demandé. Le code ouvert et un service cloud facturé à l'usage sont compatibles ; aucune exigence de sûreté, de tests, d'exploitation ou de maintenance n'est réduite.

**La cible production est une exigence ; la qualification est un résultat à prouver.** Le code existant est une base à compléter et à qualifier. Ne jamais écrire « production-ready » parce que le projet compile, que les fixtures passent ou que la documentation a été renommée.

L'architecture ci-dessous est validée par le mainteneur. Travailler dans cette architecture ; soumettre un changement structurel motivé avant de le réaliser.

Les consignes récentes du mainteneur priment sur les anciens plans. Les documents ont des fonctions distinctes :

| Référence | Autorité |
|---|---|
| Ce fichier et [PROMPT_PRODUCTION.md](PROMPT_PRODUCTION.md) | Mandat, invariants et méthode de travail |
| [Contrat d'architecture](docs/engineering/ARCHITECTURE_CONTRACT.md) et [règles de code](docs/engineering/CODING_RULES.md) | Frontières techniques et règles d'implémentation |
| [Identité, SSO et configuration](docs/sso.md), [interface](docs/ui.md) et contrats métier concernés | Exigences détaillées à conserver lors des implémentations et revues |
| [Plan](docs/engineering/IMPLEMENTATION_PLAN.md) et [décisions](docs/engineering/DECISIONS.md) | Lots, dépendances et décisions datées ; ils ne prouvent pas une livraison |
| [État constaté](docs/engineering/CURRENT_STATE.md), [validation](docs/engineering/VALIDATION.md) et [gates](docs/engineering/PRODUCTION_READINESS.md) | Avancement et preuves, limités à leurs sources, dates et périmètres |
| [Registre des travaux](docs/engineering/WORK_TRACKING.md) | Travaux en cours et à venir, décisions, handoffs et clôture des ressources |

Un contrat cible ne décrit pas une fonction disponible. Une preuve historique n'est pas transférée au checkout courant ou à un autre worktree.

**Stockage V1.** Partir d'une base neuve et initialiser directement le schéma du profil choisi. La recette couvre le premier usage puis la réouverture de cette même base. Les migrations en place, l'adoption de formats historiques et leur reprise sortent du périmètre V1. Les preuves datées restent consultables. Une purge réelle vise uniquement un stockage explicitement désigné comme jetable par le mainteneur ; le 29 novembre 2026, le mainteneur a déclaré jetables les bases locales de développement et de recette, qu'il est permis de remettre à zéro pour avancer. [Décision de stockage V1](docs/engineering/DECISIONS.md#28-novembre-2026--initialisation-native-du-stockage-v1)

**Aucun Legacy dans la V1 (décision du mainteneur du 29 novembre 2026).** Aucune V1 n'est déployée ; aucune compatibilité historique n'est à maintenir. Le chemin produit est natif et owned : stores neufs SQLite 15/16 et MySQL owned 14/15, gateway owned, identité nominative locale ou OIDC, protocoles broker V2 et gardien Full3 seul. Le format SQLite 14, produit seulement par conversion, sort du produit.
- Le code Legacy est retiré **capacité par capacité**. Chaque capacité qui n'existe aujourd'hui que par le Legacy est reconstruite en natif et testée avant le retrait de sa tranche. Les capacités concernées sont la session, le STOP, le terminal, l'export, l'ingestion, le SSE, le relais, les workloads, l'egress, la rétention, le SSO et MySQL côté gateway. Une entrée supprimée encore appelable devient un refus explicite fail-closed.
- Aucun nouveau code, test ou correctif ne vise un chemin Legacy. Un critère ou un échec propre au Legacy est `NOT_APPLICABLE` pour la V1 avec cette justification. Une preuve obtenue sur le chemin Legacy, y compris un PASS historique de gate, ne qualifie pas le chemin natif et doit être rejouée.
- Les credentials techniques partagés `runner` et `viewer` sont retirés, y compris de l'enveloppe privée owned, avec leurs fichiers de clés, la connexion dashboard par jeton viewer et `--viewer-token-file`. Le contrôle de confiance s'authentifie par le binding broker owned et par des identités nominatives d'opérateur ; les lectures passent par des identités humaines autorisées.
- [Décisions du 29 novembre](docs/engineering/DECISIONS.md#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright)

## Qualité du produit attendu

Le produit doit rendre un service complet, compréhensible et agréable à utiliser, sans imposer une infrastructure de supervision externe. Une interface légère peut être aboutie ; une longue liste de fonctionnalités ou un nombre de tests ne remplacent pas la qualité d'un parcours réel.

- Livrer les parcours de bout en bout : préparer l'installation, diagnostiquer ses prérequis, lancer une session autorisée, comprendre un refus, suivre les événements, examiner les changements, exporter dans une destination neuve, arrêter et reprendre après une panne.
- Traiter les états chargement, vide, partiel, périmé, déconnecté, non authentifié, interdit et erreur. Montrer l'action de reprise disponible et la portée des données ; ne jamais présenter une erreur comme une absence d'activité.
- Utiliser les données réelles et leur provenance. Les fixtures restent dans les tests. Ni compteur inventé, ni contrôle visuel sans effet, ni écran de démonstration ne constituent une fonctionnalité livrée.
- Soigner les libellés, les motifs de décision, la navigation clavier, le focus, les contrastes, les tailles d'écran, les thèmes et la lisibilité sous charge. Les restrictions de rôle sont appliquées côté serveur, même si l'interface cache une action.
- Prévoir installation, mise à jour du code, sauvegarde vérifiée du format V1, rétention, diagnostic et reprise d'exploitation. Le logiciel n'est pas distribué : aucune rétro-compatibilité n'est due entre builds de développement, et aucun protocole de remise en service d'une copie restaurée n'est requis pour la V1 (décision du 29 novembre 2026). Publier les limites et procédures utiles à un utilisateur ou contributeur qui ne connaît pas le dépôt.
- Conserver une contribution accessible : code et contrats relisibles, documentation cohérente, dépendances maîtrisées, tests utiles et procédure de signalement/support explicite. Ne pas inventer une équipe de support ou un engagement de service.
- Découper l'implémentation en lots sans repousser une exigence obligatoire sous une étiquette « MVP », « V2 », « plus tard » ou « optionnel ». Une extension réellement facultative est justifiée par le besoin et les gates ; toute exigence non satisfaite reste un écart ouvert.

Ces critères font partie de l'acceptation avec les invariants de sûreté. Un lot fusionnable n'est pas une release qualifiée. Les documents historiques conservent leurs résultats datés ; leur ancien périmètre ne redéfinit pas le mandat actuel.

### Direction visuelle de l'IHM de contrôle

Référence demandée par le mainteneur : [Nothin’](https://www.noth.in/?ref=siteinspire), dont l'IHM doit s'inspirer autant que possible. La déclinaison produit est précisée dans [docs/ui.md](docs/ui.md).

Le guide détaillé fourni le 30 octobre 2026 précise désormais cette direction : composition éditoriale, fond `#FAFAF8`, texte `#101010`, navigation fixe sombre `#161714`, accent citron `#E2F471` rare, Arial/Helvetica et repères Courier New, grands titres, traits fins, surfaces neutres et rayons de 4–5 px. Cette référence doit se voir dans le front livré ; une mention documentaire ne remplace pas sa réalisation. Adapter ces codes aux vues réelles d'ai-guard, avec commandes stables, libellés directs et explications de provenance.

Le mainteneur a ensuite fourni deux visuels OVPT et demandé leur adaptation au logo, y compris à l'icône de l'onglet. **OVPT devient la signature visuelle ; ai-guard reste le nom du produit.** Préserver le mot-symbole massif, les lettres nettes, l'espace et le séparateur sobre. La devise fournie est « Omnia Vincit Progressus Technologicus ». À 16–32 px, employer une déclinaison lisible plutôt que comprimer une bannière. Aucun effet orbital, 3D, police distante ou propriété juridique déduite des visuels.

- Rechercher une identité graphique affirmée : typographie expressive et hiérarchisée, base noir/blanc, contrastes francs, composition épurée, espaces de respiration et accents visuels maîtrisés.
- Adapter cette direction aux tâches de supervision : tableaux et logs lisibles, hiérarchie des actions, accès rapide aux détails, densité utile sous charge et états métier explicites.
- Préserver les thèmes clair/sombre, les repères de provenance et de sécurité, la navigation clavier, le focus, les contrastes et l'usage sur petit écran. Les animations respectent `prefers-reduced-motion` et restent compatibles avec le suivi en temps réel.
- Le thème sombre doit avoir une composition propre : noirs neutres, surfaces distinctes, texte ivoire et traits lisibles. Éviter les fonds olive boueux, les grandes surfaces citron et l'inversion automatique du thème clair. Vérifier le rendu réel, les tableaux, les formulaires, les états d'erreur et le favicon sur les deux thèmes.
- Lors d'un chantier visuel, relire les vues principales avec cette référence et vérifier leurs états de chargement, vide, erreur, péremption et activité dense sur desktop/mobile. Les captures accompagnent les tests fonctionnels et les données réelles.

## Lire avant de modifier

Pour les travaux de confinement, harness, identité, runtime, audit et déploiement,
lire aussi l’[analyse de couverture des risques reçue le 12 novembre et son
registre](docs/engineering/RISK_COVERAGE_20261112.md), puis les pièces primaires
privées indiquées. Elle retient 80 risques sur la source `711ba13`, dont un P0
conditionnel ; tous ses tests sont `NOT_RUN`. Comparer chaque fingerprint,
condition et conclusion au code courant avant correction, sans transférer une
garantie de source en qualification runtime. Conserver les rejets, les liens
de fusion et les audits antérieurs ; renseigner le statut courant et les
preuves dans le registre, sans clôture par assimilation à un correctif voisin.
Les rapports privés restent sous `.claude/audit/`, ignoré par Git ; seul leur
suivi non sensible est versionné.

Pour intégrer les livraisons externes Claude, lire le [registre des livraisons du 10 novembre](docs/engineering/CLAUDE_DELIVERIES_20261110.md). Il distingue branches originales, compositions, preuves historiques et validations encore ouvertes ; conserver les pièces privées sans les publier.

Pour les correctifs de sécurité, lire aussi le [rapport final run-2 et son
registre de prise en compte](docs/engineering/AUDIT_RUN_2_20261110.md) : huit
constats démontrés, cinq pistes à valider et trois rejets sur `696efd1`.
Consulter les pièces primaires privées et rapprocher chaque fingerprint du
code courant avant correction ; ne pas assimiler un correctif voisin à sa
clôture. Les audits précédents restent des entrées obligatoires distinctes.

1. `docs/engineering/ARCHITECTURE_CONTRACT.md` : frontières et invariants.
2. `docs/engineering/CODING_RULES.md` : règles de code applicables.
3. `docs/engineering/PRODUCTION_READINESS.md` : gates G01 à G12 et écarts actuels.
4. `docs/engineering/TEST_STRATEGY.md` : tests existants, tests manquants et preuves.
5. Le code, les contrats et les documents directement concernés par la tâche.

Pour tout correctif de sécurité, lire le [registre des audits](docs/engineering/AUDIT_FOLLOWUP.md#registre-des-audits), le [rapport final run-1](docs/engineering/AUDIT_FOLLOWUP.md#audit-final-run-1) et le [suivi multi-worktrees de novembre](docs/engineering/AUDIT_FOLLOWUP.md#audit-multiworktree-20261108), puis les pièces primaires et le lot concernés indiqués dans ces registres. Revérifier les constats contre la source courante et conserver reproduction, régression, revue et limites ; un ancien correctif partiel ne clôture pas le constat résiduel. Si les pièces privées ne sont pas accessibles, le signaler explicitement et poursuivre les travaux indépendants.

Les rapports privés peuvent être conservés dans `.claude/audit/`, qui reste
ignoré par Git et exclu des workspaces, images et exports distribués. Conserver
pour chaque run ses pièces originales, références de source, manifestes et
empreintes, sans remplacer un rapport historique par son successeur. Le suivi
versionné ne contient que les références, statuts, corrections et preuves
expurgées ; il ne publie pas les rapports ou traces privés. Avant de supprimer
un worktree qui porte cet historique, en vérifier une copie pérenne hors du
worktree. Une copie ou un manifeste valide ne transforme pas un test `NOT_RUN`
en test exécuté ni un risque plausible en vulnérabilité démontrée.

Pour le chantier global, lire aussi `PROMPT_PRODUCTION.md` et `docs/engineering/IMPLEMENTATION_PLAN.md`. Pour l'identité, les permissions, la configuration, l'inférence interne ou la découverte, lire le contrat canonique `docs/sso.md` ; pour les vues et les travaux visuels, lire `docs/ui.md`. Pour une publication, lire `docs/engineering/RELEASE_CHECKLIST.md`. Pour TLS, mTLS, certificats ou le NAS, lire d'abord `docs/engineering/INFRASTRUCTURE_PKI.md`.

Ces consignes s'appliquent aux agents principaux, sous-agents et revues. Les exigences récentes du mainteneur priment sur les anciens plans. Signaler un conflit réel ; ne pas réinterpréter un document historique pour réduire la cible à un MVP.

## Architecture et langues imposées

- Front existant en **TypeScript** ; l'exception de langage est limitée au frontend et à ses tests JS/TS. Le mainteneur autorise TS/JS/Python pour le front ; conserver ici le choix TS.
- Tout code applicatif hors front, y compris gateway, broker, collecteur, adaptateurs, outils de contrôle et nouvelles automatisations propres au projet, est en **Rust**.
- TOML, YAML, JSON, Dockerfiles et commandes d'utilisation restent des configurations. Ne pas introduire de logique métier en scripts Python, JavaScript ou shell hors front.
- Le front est compilé puis servi par un dashboard Rust **dans Docker/Podman** ; aucun serveur Node de production n'est requis.
- Dashboard, gateway/collecteur et workers sont séparés. Le broker Rust s'exécute dans le périmètre de contrôle de confiance : poste local ou service de plateforme cloud.
- Le mainteneur a autorisé le 30 octobre la direction [broker permanent et gardien TTY du même binaire Rust](docs/engineering/BROKER_SUPERVISION.md), avec IPC local privé et échéances durables. L'accord couvre code, configurations et tests, sans installation automatique de service OS ni action cloud/PKI. Conserver les plans fournisseurs1/2/3 et leurs bindings ; ne pas présenter la conception approuvée comme une supervision déjà livrée ou qualifiée. Le broker n'emploie que le gardien Full3 ; une sélection Legacy est refusée explicitement.
- Aucun socket de moteur, mode privilégié ou montage du projet original dans les conteneurs applicatifs.
- Chaque session utilise un volume de travail alimenté par copie filtrée ; l'export crée une nouvelle destination. Le projet original n'est jamais réécrit automatiquement.
- Un client (`tenant`) peut réserver jusqu’à 100 workers dans le profil G10. Chaque worker appartient exclusivement à un client ; un client peut posséder plusieurs conteneurs/pods. Les services de contrôle peuvent être partagés et ne sont pas des workers clients.
- Une base SQLite distincte par client est le stockage actuellement livré. La cible approuvée couvre SQLite local, MySQL distant avec identifiant et mot de passe, et MySQL distant avec identifiant, mot de passe et mTLS. Le choix est configurable et les trois profils partagent les contrats, règles, événements et relais. Le gateway ouvre uniquement la base configurée, vérifie le schéma et la liaison au tenant, puis ajoute les nouveaux événements à son historique. Lire le [contrat de stockage](docs/engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant) et le [cahier de tests SQL](docs/engineering/TEST_STRATEGY.md#stockage-sql-configurable--à-qualifier). La configuration `deployment_mode=cloud` ne déploie pas une infrastructure.
- Kubernetes est la cible d'adaptateur cloud, non disponible dans le broker actuel. Ne pas confondre la valeur de métadonnée `runtime=kubernetes` et un lancement de pod réellement implémenté.

## Identité utilisateur, SSO facultatif et traçabilité complète

Le [contrat canonique d'identité, SSO et configuration](docs/sso.md) est obligatoire pour ce chantier. Il décrit une **cible à implémenter et qualifier**, comprenant l'identité locale nominative hors ligne et le SSO facultatif à l'installation, dont le support reste obligatoire dans le produit. ai-guard est un client OIDC configurable (Keycloak, Entra ID ou autre fournisseur qualifié), avec Authorization Code + PKCE S256 et clients publics ; aucun `client_secret` distribué. Vérificateurs privés éphémères, réponses et autorisations validées côté Rust ; le frontend ne fait pas autorité.

Les appartenances et permissions sont établies par le contrôle. Le mapping configurable des claims vérifiés s'applique au jeton d'accès côté Rust, avec périmètre d'organisation/tenants explicite. Le rôle externe de découverte `admin-ai-guard` n'est pas codé en dur pour les autres installations. Ni nom de compte, ni administration du realm, ni rôle applicatif ne donnent de credential `runner` ou d'accès implicite à un autre client. Le mode local suit le même contrat d'autorisation/audit.

L'attribution complète lie utilisateur initiateur → demande → session → agent → délégation → sous-agent → action/commande → décision → acceptation broker → exécution observée → résultat et changements. Distinguer initiateur, acteur effectif et causalité ; une action d'agent ne prouve pas une instruction humaine explicite. Les identités d'exécution sont propres, bornées, révocables et sans élévation lors d'une délégation. Aucun jeton SSO humain ni credential `runner` dans un worker. Les authentifications ai-guard et Codex/Claude restent distinctes ; ne pas réattribuer l'historique des anciennes clés partagées.

Tracer demandes/réponses visibles, délégations, outils, commandes structurées, décisions/approbations, sorties et changements observés dans un audit indépendant, durable, vérifiable et exportable, avec points de contrôle signés selon le contrat. Masquer les secrets avant persistance/diffusion ; contrôler accès, rétention, volumes et contenus sensibles. Toute omission, troncature, perte ou couverture partielle est explicite. Un sous-agent seulement déclaré reste `declared` ; aucune chaîne complète authentifiée sans preuves d'identité et de médiation. Un audit obligatoire indisponible bloque l'action.

Les [axes de configuration indépendants](docs/sso.md#configuration-par-axes-indépendants) couvrent topologie, identité, tenants/permissions, agent, abonnement/API/inférence interne, réseau/TLS, administration et exploitation. Les cas d'usage sont non exhaustifs. Fournir des profils simples, sans coupler SSO et fournisseur IA ; valider choix résolus et prérequis, puis refuser clairement les combinaisons incompatibles ou non qualifiées. Aucun réglage ne désactive un invariant ; aucune combinaison non testée n'est annoncée qualifiée.

## Essai rapide et environnement SSO de découverte

Le [parcours canonique de découverte](docs/sso.md#essayer-sans-configurer-toute-une-infrastructure) vise **environ cinq minutes**, sans garantie : Compose documenté, une seule clé API du fournisseur choisi, diagnostic, accès disponibles et premier agent réel audité. Distinguer préparation des images, démarrage à chaud, étapes manuelles et temps mesurés ; conserver confinement et audit.

Fournir le [profil Keycloak](docs/sso.md#profil-keycloak-de-découverte) local loopback **explicitement activé**, épinglé et préconfiguré, avec ses quatre comptes publics : `admin / admin` (realm), `admin-ai-guard / admin-ai-guard` (rôle applicatif), `user-1 / user-1` et `user-2 / user-2` (sans ce rôle). Ces identifiants ne sont jamais les valeurs par défaut d'une installation normale ; préserver credentials, bases et volumes existants. Aucun nom de fichier Compose n'est imposé.

La recette montre vraie connexion, action autorisée non destructive et trace attribuée, avec refus de rôle/périmètre, sans activité fictive. Identifier le realm comme démonstration. Livrer ensemble code, tests et procédures de découverte/raccordement entreprise, sans prétendre qualifier Keycloak en production ni fermer un gate par documentation.

## Clients et authentification dynamiques

Le projet fournit Dockerfiles et instructions ; le client construit et distribue ses images, y compris hors Internet. Aucune image publique préconstruite n'est obligatoire. Le [profil d'inférence interne](docs/sso.md#inférence-interne-et-déploiement-sans-internet), **à implémenter et qualifier**, lie URL, modèle, format compatible OpenAI précis/adaptation Claude, référence de credential, chaîne publique d'AC privée et destinations approuvées. Préparer le worker sans désactiver TLS, sans clé privée d'AC ni repli cloud ; les presets actuels ne prouvent pas ce parcours.

Le produit doit prendre en charge **Codex CLI et Claude Code, chacun avec abonnement et avec clé API**. Détecter les capacités disponibles et permettre une sélection explicite ou automatique du client et du mode, sans argv fournisseur imposé à l'utilisateur. Le choix résolu, sa provenance et ses prérequis sont visibles avant lancement et liés à l'autorisation lorsque leur changement affecte l'exécution.

La sélection explicite prime. Un abonnement demandé ne bascule jamais silencieusement vers une API facturée. Refuser une configuration ambiguë ; distinguer connexion requise, client absent, version incompatible et credential indisponible. Utiliser les mécanismes officiellement pris en charge, sans extraction implicite des caches OAuth ou du keychain hôte.

Le mainteneur autorise un `.env` local avec les clés fournies : fichier privé, ignoré par Git, exclu du workspace et des artefacts/frontend. Ne transmettre que les credentials nécessaires au client et au mode retenus par le handoff privé du contrôle, jamais le `.env` complet. Aucun secret dans argv, autorisations, logs, événements ou captures. Les exemples n'ont aucune valeur réelle. Les quatre parcours demandent leurs tests réels ; aides et fixtures ne qualifient ni abonnement, ni API, ni conversation interactive.

### Budget des validations fournisseur

Le mainteneur demande des essais économes : Luna pour l'orchestration des tests, tests ciblés selon le risque, aucune relance systématique E2E ou fournisseur. Les prochains essais Claude utilisent explicitement **Haiku 5.5**, identifiant officiel `claude-haiku-5-5` ; pas d'alias susceptible de résoudre un autre modèle ni de basculement silencieux. Les résultats historiques avec l'alias `haiku` ne sont pas rétroactivement qualifiés 5.5. Un appel modèle réel doit avoir un critère utile, une limite et une preuve ; après un défaut du harnais, corriger celui-ci hors ligne avant de recommencer. Une suite complète logicielle reste pertinente pour un changement transverse, sans la répéter par réflexe.

## Vue cloud unifiée par client

Un **dashboard unique par client** regroupe tous ses agents, sous-agents, workers et sandboxes, même répartis sur plusieurs brokers, hôtes ou runtimes. Aucun dashboard par worker à consulter. La V1 doit prouver 100 réservations durables pour un même client. La recette sur moteur emploie A1/A2 chez A et B1 chez B. L'identité authentifiée sélectionne le tenant : A voit tout A selon son rôle, B tout B, sans exposition inter-client.

Le control plane rassemble registre, événements, décisions, quotas et usage du client ; l'UI utilise ses API autorisées et son flux temps réel, sans moteur ni secrets runner. Afficher autorité d'exécution, provenance, fraîcheur et dernier état connu. Un broker déconnecté ou une collecte partielle n'est jamais présenté comme une vue complète ou zéro activité. Quotas et comptage restent cohérents au niveau du tenant.

Le [contrat des vues par permissions](docs/ui.md#vues-utilisateur-et-administration-unifiée--cible-à-livrer), **à implémenter et qualifier**, couvre utilisateur, administration et synthèse à 360° du périmètre autorisé : utilisateurs, agents/sous-agents, sessions, sandboxes, workers/brokers, décisions, incidents, quotas, usage et configurations. Droits/configuration effectifs viennent de Rust. Distinguer contexte personnel et administration, métadonnées, contenus, export et mutations ; retirer les données devenues interdites après changement de droits/périmètre, y compris détails, caches et flux. Un bouton visible ne constitue jamais une autorisation.

Conserver le cœur commun local/cloud et les frontières existantes. L'agrégation n'autorise ni fusion des bases clients, ni credentials globaux chez les workers, ni nouveaux microservices sans nécessité. Workload identity, transports, connexion des brokers distants et reprise restent à implémenter et qualifier ; cette consigne ne les déclare pas livrés.

## Créer et piloter une session depuis le dashboard

Le mainteneur a autorisé le 15 novembre 2026 deux parcours obligatoires : **créer une session IA** depuis le dashboard et **envoyer une courte consigne à une session existante**. Le [contrat de contrôle de session](docs/engineering/SESSION_CONTROL.fr.md) et sa [version anglaise](docs/engineering/SESSION_CONTROL.md) fixent cette cible à implémenter et qualifier, sans annoncer de disponibilité.

Le contrôle authentifié établit tenant, identité, droits LaunchSession/SendSessionMessage distincts et ACL ; aucune élévation depuis lecture, administration ou ApproveLaunch. Préparation retenue puis lancement de l’intention exacte, audit durable avant effet, binding au vrai worker/tentative/canal, idempotence et incertitude de livraison restent obligatoires. Utiliser les protocoles conversation officiels, sans injection TTY ni repli réseau/legacy ; préserver le réseau None et l’egress Rust approuvé. Aucun credential runner dans le front ou le worker, aucun jeton SSO humain dans le worker ; le navigateur garde seulement son bearer humain en mémoire selon le contrat SSO.

L'arrêt d'une session exige la capacité distincte `StopSession`, accordée par défaut à l'initiateur et attribuable par un administrateur du tenant (décision du 29 novembre 2026). Seule exception à l'identité nominative : l'utilisateur OS du broker peut déclencher un arrêt local d'urgence par IPC quand le gateway est indisponible. Cet arrêt est inscrit au journal du broker avec l'attribution `trusted_control_local` (`declared`), puis rapproché de l'audit central au retour du gateway. Cette voie ne permet ni démarrage, ni export, ni approbation.

Ce lot cohérent est délégué sur **une branche et un worktree**, avec code et guides EN/FR ; le coordinateur garde les tests, la revue de composition, l'intégration, le push et la fermeture. Une interface désactivée ou un mock permanent ne constitue pas la livraison des deux parcours.

## Trois approches Jev et décision locale

Le produit doit distinguer explicitement trois moteurs sélectionnables : **Jev réel** via son contrat authentifié, **moteur Rust déterministe sans modèle**, et **petit modèle local Jev-like** conteneurisé dans Docker/Podman. Ne pas appeler les deux derniers « Jev réel » ni leur attribuer sa couverture sans preuve. Le choix est visible, audité et configurable ; une panne ne permet pas de changer silencieusement de moteur ou de niveau de contrôle.

Pour Jev réel, le mainteneur a confirmé `POST https://api.typesafe.ai/v1/systemone`, Bearer et le modèle demandé `jev-latest`. Conserver le modèle effectivement retourné : cet alias peut évoluer. L'adaptateur de décision utilise une question `choice` (`allow|deny|review`) ; l'exemple `noul` fourni illustre un autre type du même contrat. Le header `TypeSafe-Danger-Zone-Long-Context` n'est pas envoyé par défaut : notre état de décision est réduit et borné, sans contrat long à transmettre. Aucun credential Jev dans un worker. Voir les [contrats officiels](https://docs.typesafe.ai/api/system-one), [Choice](https://docs.typesafe.ai/primitives/choice) et [modèles](https://docs.typesafe.ai/models).

Le moteur Rust a une couverture sémantique incomplète et imparfaite. Des règles et un code robustes ne constituent pas une compréhension exhaustive des intentions, des langages ou des effets transitifs. Nommer les limites et cas inconnus ; ne promettre ni perfection ni équivalence avec un évaluateur modèle. Le petit modèle local est lui aussi faillible : sortie validée et bornée, provenance explicite, incertitude et délai gérés, aucun score présenté comme probabilité calibrée sans validation.

Pour le moteur local, le mainteneur remplace la piste Gemma par une sélection adaptée au besoin, avec **au plus 4B de paramètres et une cible 500 Mo–1 Go de RAM**. Le choix du modèle reste délégué à l'orchestrateur. Modèle/révision, quantification, fenêtre de contexte, CPU, mémoire et délais sont configurables. Appliquer la limite mémoire au conteneur, mesurer le pic réel et les OOM ; une taille de fichier ou une simulation ne prouve pas le respect du budget. Préférer un modèle de génération/classement textuel adapté ; le modèle d'embeddings suggéré n'est pas imposé. Aucune prétention de performance avant essai réel borné. Aucun téléchargement lourd ni matrice d'inférence répétée sans nécessité.

Quel que soit ce moteur, les autorisations centrales, refus d'audit, isolation tenant et confinement broker/runtime restent appliqués indépendamment. Aucun secret Jev ou contrôle dans le worker métier ou dans le modèle local. Aucun modèle ne peut lever un refus impératif. Rust reste le langage de notre logique et de nos adaptateurs ; un runtime d'inférence tiers doit être identifié, épinglé et isolé, sans ajouter de service métier dans un autre langage.

## Contrat multi-client et interconnexion

- Le client est choisi à partir d'une identité authentifiée ; aucun header libre, querystring, corps JSON ou label fourni par un worker ne peut choisir son périmètre.
- Le contrôle de confiance agit par le binding broker owned et par des identités nominatives d'opérateur, sans credential technique partagé `runner` ni `viewer`. Les lectures d'un client passent par des identités humaines autorisées de ce client. L'identité `worker` ne peut utiliser que son relais autorisé, sans accès au registre, aux métriques globales ou aux secrets du contrôle.
- L'autorisation d'un échange est dirigée `source → destination + canal`, bornée dans le temps si configuré et révocable. Même client n'implique pas communication libre. Les échanges entre clients sont refusés.
- Réservation/quota, état du worker, autorisation du relais, message et mesure terminale s'appuient sur des transactions durables avec audit obligatoire. Les reprises sont idempotentes ; une divergence de contenu pour la même identité est un conflit.
- Les messages du relais sont des données métier stockées dans la base du client ; l'audit ne duplique pas leur corps. Ne jamais y envoyer des secrets sans un mécanisme de protection explicite.
- Le relevé actuel est du temps d'allocation CPU/RAM, pas une mesure de CPU réellement consommé, pas un prix et pas une facture. Il porte `billable=false`. Ne pas inventer une durée ou déclarer zéro lorsqu'une observation runtime manque.
- La recette locale standard emploie **3 workers**, A1/A2 chez A et B1 chez B, plus les services de contrôle. La capacité de réservation est vérifiée séparément sur 100 réservations durables pour un client, sans lancement de conteneurs.

Lire `docs/engineering/CLOUD_TENANCY.md`, `docs/engineering/LOCAL_CLOUD_TESTS.md` et `docs/engineering/USAGE_METERING.md` pour tout changement touchant ces contrats.

## Invariants de sûreté

- Une autorisation et les traces obligatoires doivent être durables avant lancement. Une erreur d'audit ou de décision bloque le lancement ; aucun repli d'exécution métier sur l'hôte. Exception décidée le 29 novembre 2026 pour les seules actions qui retirent un accès, comme la déconnexion ou la révocation : elles ne sont jamais bloquées par un audit indisponible. La session est fermée localement et la réponse indique explicitement l'audit indisponible ; l'événement de clôture est inscrit au retour de l'audit.
- Exécuter le moteur par programme et arguments séparés ; aucune interprétation de la commande métier par un shell hôte.
- Conserver le réseau coupé par défaut, les limites, le profil non privilégié et le refus des liens/traversées de chemins.
- Distinguer `observed`, `declared` et `inferred`, couverture native et couverture générique. Une information inconnue reste inconnue.
- Une demande, une autorisation, un démarrage et un effet constaté sont des événements distincts. Ne pas transformer un log fournisseur en preuve indépendante.
- Ne pas promettre de contrôle des actions transitives sans preuve d'un canal de médiation avant l'action et de tests de contournement.
- Ne jamais afficher, committer ou transmettre des secrets pour produire une preuve. Masquer avant persistance/diffusion ; conserver les clés et données existantes.
- Ne pas supprimer le dépôt, un worktree principal, des volumes, des preuves ou une configuration existante pour obtenir un test vert. Toute destruction doit être ciblée et autorisée.

## Chantier P1 — contrôle et supervision des sorties réseau

**À développer et qualifier avant la qualification production des parcours avec Internet.** Le mainteneur demande de contrôler les sites et services qu'un agent peut joindre, et de rendre ses tentatives visibles dans le dashboard. Cette exigence ne déclare aucun filtrage déjà livré.

- Conserver le refus par défaut ; autoriser les destinations nécessaires par politique du tenant et de la session. Un domaine inconnu reste bloqué jusqu'à décision autorisée ; les autorisations temporaires sont bornées, expirables et révocables.
- Appliquer le contrôle depuis le périmètre de confiance Rust, hors du worker, à tous ses processus : clients IA, `curl`, Python, Git et descendants. Définir aussi la couverture des outils Web et MCP exécutés à distance ; aucun chemin non couvert n'est présenté comme filtré.
- Refuser par défaut les accès à l'hôte, aux services de contrôle, aux autres tenants et aux métadonnées cloud. Les services internes nécessaires suivent des autorisations explicites et limitées à leur fonction.
- Enregistrer durablement la décision avant la connexion autorisée ; un échec de cet audit bloque la sortie. Corréler tenant, session, agent/worker, destination, motif et résultat réellement observé ; distinguer demande, autorisation et connexion effective.
- Afficher refus, demandes d'autorisation, expiration/révocation et couverture dans le dashboard. Masquer les secrets avant persistance ; ne pas collecter par défaut les corps ni les URL complètes avec paramètres sensibles. Durées et volumes restent inconnus sans observation.
- La réputation d'un site et Jev peuvent conseiller la décision ; ils ne remplacent pas le confinement et ne garantissent ni innocuité du contenu ni absence d'injection de prompt. Une destination autorisée conserve le même contrôle des permissions et des secrets.
- Critères d'acceptation : sur Docker, Podman et Kubernetes réels, vérifier domaine autorisé, domaine inconnu bloqué, autorisation temporaire puis révocation, refus inter-tenant, panne d'audit et tentatives de contournement par DNS, redirection, IP directe, IPv6 ou tunnel. Documenter la portée HTTPS et des outils distants ; relier les preuves à G05/G07/G11, avec revue indépendante et guides EN/FR synchronisés.

## Méthode de travail

**Tenir le [registre des travaux](docs/engineering/WORK_TRACKING.md) à jour pendant toute intervention.** Au démarrage ou à la reprise, vérifier le lot contre Git, ses preuves et ses exécutions. Inscrire les lots à venir dès qu'ils sont identifiés. Mettre le registre à jour après chaque affectation, changement d'état, validation, intégration et fermeture, puis avant tout relais et toute fin de session. Le coordinateur tient le registre canonique dans le checkout principal et y conserve les décisions et résultats datés transmis par les sous-agents.

**Un seul coordinateur à la fois.** Depuis le 29 novembre 2026, à la demande du mainteneur, Claude Code coordonne seul la V1 : affectations, intégration, push, registre et fermeture des ressources. Codex est arrêté. Ses worktrees et branches sont repris depuis leur état Git, après commit de son travail non commité. Avant toute reprise ou affectation, vérifier qu'aucun autre coordinateur n'écrit encore : date du registre, écritures récentes dans les worktrees, processus Cargo et pushes récents. Un doute se soumet au mainteneur. Luna et GPT-6.2 Astra sont des modèles Codex ; sous Claude Code, le coordinateur choisit l'équivalent disponible et l'indique dans le mandat.

**Compilation parallèle.** Le fichier local `.cargo/config.toml` du checkout principal partage un `build-dir` entre tous les worktrees. Les builds s'y sérialisent et des exécutables de test de sources différentes s'écrasent sous le même nom. Chaque lot compile donc avec son propre `build-dir` et sa propre cible, au moyen d'un sémaphore commun limité en créneaux et en espace disque. L'exécutable est localisé par `--message-format=json` et copié avec son empreinte avant exécution.

Pour chaque changement, identifier le besoin, les fichiers touchés, les risques, le test pertinent et le critère d'acceptation. Examiner l'état Git et préserver le travail existant. Découper en changements relisibles ; ne pas refondre des modules sans nécessité liée au besoin.

Pour une correction, reproduire le défaut avant de modifier le comportement lorsque c'est possible, puis conserver une régression pertinente. Pour une documentation, vérifier les liens, les commandes, les contradictions et les statuts. Ne pas créer de tests sans valeur uniquement pour augmenter un compteur.

Préférence de test du mainteneur (30 octobre 2026) : utiliser **Luna pour les sous-agents chargés d'exécuter les tests**, privilégier les comportements réels et les vérifications ciblées. Un vrai Codex dans un worker est autorisé dans le cadre de cette qualification, avec les contrôles de credentials et de confinement applicables ; cette autorisation ne donne pas accès à une infrastructure cloud/PKI externe. Ne pas multiplier les mocks ou relancer systématiquement toute la matrice E2E. Choisir les régressions selon les fichiers et risques touchés ; réserver les campagnes complètes aux changements transverses, aux régressions non résolues et aux jalons de qualification qui les exigent. Cette économie de quota ne transforme pas un test non exécuté en PASS et ne supprime aucun gate obligatoire.

**Parallélisme obligatoire lorsque des tâches indépendantes peuvent avancer utilement.** Rechercher ces occasions à chaque lot et les déléguer sans attendre une nouvelle demande du mainteneur : implémentation, infrastructure, documentation, tests et revue peuvent avancer en parallèle lorsque leurs dépendances le permettent. Une compilation ou un test en cours ne justifie pas de laisser un chantier indépendant à l'arrêt.

Retour du mainteneur du 9 novembre : cette délégation doit faire avancer les
**gros chantiers d'implémentation**, pas se limiter aux tests, revues et notes.
Attribuer aux chantiers indépendants ouverts un propriétaire de développement,
un périmètre et un livrable de code vérifiable ; nommer toute dépendance qui
empêche réellement de coder, puis poursuivre les autres chantiers. Réaffecter
les agents disponibles sans attendre une nouvelle relance du mainteneur.

Cette règle inclut les compilations et validations indépendantes : ne pas imposer
une file globale uniquement pour ménager le poste de développement. Attribuer des
cibles et données distinctes, borner les ressources et mesurer la pression réelle.
Un essai peut durer plusieurs minutes sur le Mac chargé ; distinguer lenteur,
expiration d'une observation, limite de ressources et défaut du produit. Adapter
les budgets du harnais lorsque c'est justifié, sans augmenter silencieusement les
échéances du produit ni affaiblir une assertion de sûreté.

Attribuer des propriétaires de fichiers clairs et des worktrees distincts lorsque nécessaire. Transmettre à chaque sous-agent la présente politique, le contrat d'architecture, son périmètre et la preuve attendue. Coordonner les fichiers partagés, les mutations de runtime et les caches de compilation ; ne pas paralléliser une dépendance ni multiplier les tests pour occuper les agents. Conserver la préférence Luna et les validations ciblées ci-dessus. Intégrer puis faire relire les modifications de sécurité, d'audit, d'import/export et de lancement par un second regard.

Mettre à jour les preuves et les écarts après chaque lot. Si une dépendance externe manque, marquer la qualification concernée `BLOCKED` ou `NOT_RUN`, continuer les travaux indépendants et indiquer précisément ce qui manque. Une fonctionnalité factice, un mock permanent ou une exception qui transforme le blocage en succès ne clôture pas le lot.

### Demandes, délégations bornées et refus d'outillage

**Escalade des blocages techniques.** Dès qu’un blocage technique est établi, confier systématiquement son déblocage à un sous-agent GPT-6.2 Astra avec effort `max` et un mandat borné. Lancer les mandats indépendants en parallèle et poursuivre le développement disponible. Exiger un correctif vérifiable ou la dépendance précise qui le rend impossible, avec la preuve et la décision attendue. Les essais ciblés restent confiés à Luna.

Avant une action sensible ou une délégation, distinguer lecture/remédiation ciblée
et reproduction ou intégration nécessitant des effets réels déjà autorisés. Choisir
le travail minimal utile au besoin ; ne pas ouvrir un audit complet par réflexe
ni ajouter des scénarios offensifs inutiles. Réutiliser le mandat et les autorisations
déjà établis ; les préciser quand la cible, les effets ou les limites changent,
sans demander une réapprobation systématique.

**Mandat obligatoire avant chaque affectation ou réaffectation.** L’agent
principal renseigne ces éléments avec les faits du lot et les transmet au
sous-agent avant son premier outil.

- Expliquer l’**objectif et sa raison**. Citer la demande du mainteneur, le
  comportement à obtenir et la raison du périmètre choisi.
- Fixer le **périmètre de travail**. Indiquer le dépôt, le commit de départ, la
  branche ou le worktree, les contrats à lire et les chemins exacts autorisés
  en lecture et en écriture. Nommer le propriétaire des fichiers partagés.
- Décrire les **données et l’environnement**. Identifier les fixtures ou données
  autorisées, la sandbox, l’adresse loopback utilisée et les destinations
  réseau effectivement autorisées, selon le lot.
- Borner les **opérations**. Préciser les commandes ou effets permis, les
  restrictions applicables et les ressources partagées à coordonner.
- Fixer le **livrable et son acceptation**. Donner le comportement à vérifier,
  le test ou contrôle ciblé, la preuve à remettre et les limites établies.

Indiquer les rôles, outils et permissions constatés ainsi que les inconnues
qui affectent le lot. Pour une reproduction, préciser les limites établies de
temps et de ressources. Arrêter l’essai au premier résultat qui tranche, au
plafond ou au refus.

Si un fichier, une dépendance ou un effet hors mandat devient nécessaire,
signaler le besoin précis au coordinateur. Poursuivre les travaux indépendants
autorisés. Donner en retour les fichiers touchés, les vérifications réellement
exécutées et les points ouverts. Le coordinateur décide de l’intégration et du
nettoyage.

Ne qualifier une cible de « locale », « en développement » ou « isolée » que si
c'est vérifié ; ces mentions ne donnent aucun droit supplémentaire. Une revue
sans exécution et un test exécuté produisent des preuves différentes : annoncer
le mode réellement employé et ce qu'il ne permet pas de conclure.

Pour les commandes, fixer le répertoire, les chemins et les ressources exacts
avant toute mutation. Séparer l'inventaire en lecture seule, la modification et
sa vérification ; une sortie précédente ou un ancien nom ne prouve pas que la
ressource courante est la bonne. Préférer les arguments structurés et les chemins
littéraux ; ne pas injecter de texte non fiable dans un shell, `eval` ou une
substitution de commande. Éviter les commandes longues qui mélangent plusieurs
effets et les sélections larges lorsqu'une cible précise suffit. Ne jamais
afficher l'environnement complet, les credentials ou les arguments susceptibles
de contenir un secret. Borner les sorties et les délais, conserver le code de
sortie de l'opération utile et vérifier sa terminaison réelle avant une autre
mutation de la même ressource. Dans l'orchestration, vérifier aussi les échecs
renvoyés sans exception (`isError`, `exit_code`, annulation) avant toute étape
qui dépend du succès de l'outil précédent. Ces précautions réduisent les erreurs évitables ;
elles ne garantissent pas l'absence de refus d'outillage.

Lorsqu'un chantier impose un profil d'exécution isolé, le transmettre explicitement
à tous les descendants avant leur premier outil. Une compilation peut exécuter des
build scripts : elle relève du même profil que les tests. Le sous-agent d'exécution
attend le gel de source, sa cible de compilation propre et le feu vert du coordinateur ;
un exemple Cargo dans un README ne lui donne pas un repli natif. Une commande ou un
harnais manquant se clarifie auprès du coordinateur, sans créer une autre sandbox ni
élargir les permissions. Conserver les travaux indépendants pendant cette clarification.

Une référence dans le code à un service externe n'autorise pas à agir sur ce service.
Nommer explicitement tout besoin d'accès, de donnée réelle ou d'action externe non
déjà autorisé ; poursuivre les travaux qui n'en dépendent pas. Transmettre les
instructions utiles et des pointeurs précis, sans recopier conversation, journaux
complets, secrets ou blocs de mémoire de session. Décrire honnêtement l'intention
et le périmètre défensif ; l'autorisation du mainteneur ne supprime pas les contrôles.

Un refus métier attendu, par exemple HTTP 403, peut être l'oracle d'un test ; une
erreur de compilation ou un timeout d'observation n'est pas un refus de sûreté
de l'outillage. Après une erreur d'observation, reprendre le même handle et
vérifier le processus réel, sans redémarrer parce que le seul polling a expiré.

Après un refus de sûreté de l'outillage, conserver le message exact expurgé des
secrets, en signalant toute expurgation, et les éléments observables : heure, lot,
phase, agent, outil, modèle,
surface/chemin d'accès, source du refus et identifiant de requête. Marquer les champs
absents `inconnu` ; ne pas attribuer sans preuve le refus à une cause ou à un contrôle
interne. Si un avis vague ne permet pas d'établir sa nature ou sa source, laisser
ces champs `inconnu`. Marquer l'opération bloquée `BLOCKED` et ses tests non exécutés `NOT_RUN`,
jamais `PASS` ni `RED` produit. Ne pas relancer la même opération, même sous une
autre formulation, ni reconstruire sa sortie manquante par supposition ou par
agrégation d'autres réponses.

Ne pas dissimuler l'intention, retirer un contrôle ou changer de modèle pour forcer
une réponse, ni fragmenter l'opération refusée pour en reconstituer l'exécution.
Le dépannage normal d'un modèle approuvé reste permis sans reprendre l'opération
refusée. Une clarification peut documenter les faits manquants en conservant
intention et autorisation réelles ; elle ne réautorise pas l'opération refusée.
Garder le lot concerné `BLOCKED` et poursuivre les tâches distinctes autorisées ;
ne pas étendre ce statut à tout le chantier ou au goal tant qu'un travail autorisé
indépendant reste possible, ni inventer un échec du produit. Nommer précisément la
dépendance nécessitant une décision ou information du mainteneur.

Daybreak et une meilleure formulation ne garantissent aucun seuil d'absence de
refus ; des [activités légitimes peuvent encore être bloquées](https://learn.chatgpt.com/docs/cyber-safety).
Vérifier droits, réglages, modèle approuvé, connexion et workspace observables sur
chaque surface, sans supposer leur propagation aux sous-agents ni déduire la cause
d'un état UI périmé. Si nécessaire, proposer un signalement au
support expurgé des secrets avec les faits disponibles ; aucun taux de réussite non mesuré.
Consulter la documentation officielle à jour : [contrôles supplémentaires](https://help.openai.com/en/articles/20001326)
et [dépannage Daybreak](https://help.openai.com/en/articles/20001259).
Le [cadre documenté et les contrôles effectifs](https://learn.chatgpt.com/docs/cyber-safety/recommended-configuration)
restent distincts.

### Cycle de vie des branches, des worktrees et des caches

Appliquer la [procédure de cycle de vie](docs/engineering/WORKSPACE_LIFECYCLE.md) à la création, à la reprise, à l'intégration et à la fermeture d'une branche de travail ou d'un worktree, et avant toute purge de cache. La clôture impose le retrait des branches de travail et des worktrees intégrés dès que les vérifications de conservation et d'usage sont satisfaites.

**La clôture impose la suppression de la branche de travail et du worktree secondaire déjà intégrés.** Vérifier l'intégration, les usages actifs et la conservation du travail avant suppression. Conserver le dépôt principal et les références pérennes. Consigner toute dépendance, preuve ou autorisation manquante et garder la fermeture de la ressource ouverte.

Le mainteneur demande de gérer les worktrees de leur création à leur suppression. Un checkout secondaire n'est pas une archive permanente.

- À la création, relever propriétaire, objectif, branche/base, périmètre de fichiers, cible de compilation et emplacement des preuves. Utiliser l'isolation existante et des noms explicites ; préserver le checkout principal et les travaux de l'utilisateur.
- Garder des propriétaires de fichiers clairs. Partager les intermédiaires Cargo entre worktrees compatibles par `build.build-dir` et garder les exécutables et preuves propres à chaque checkout. À la reprise, mesurer les caches et rapprocher leurs consommateurs avant de compiler. [Cycle de vie des caches](docs/engineering/WORKSPACE_LIFECYCLE.md#ouvrir-et-exploiter-une-ressource)
- Avant fermeture, vérifier l'intégration des changements, leurs validations et la référence distante après push. Inventorier les fichiers suivis, non suivis **et ignorés**, ainsi que les processus ou configurations qui utilisent encore ce chemin.
- Conserver hors du checkout toute preuve, configuration privée, credential, certificat ou donnée persistante nécessaire. Un binaire encore utilisé par un gardien et ses ancres ne sont pas des fichiers jetables. Une suppression de worktree n'autorise ni suppression de volume ni arrêt d'une ressource non attribuée.
- Supprimer le worktree secondaire devenu inutile après ces contrôles, de préférence propre et avec la commande Git prévue à cet effet. Ne pas utiliser `--force`, `reset` ou `clean` pour masquer des données ou changements non intégrés ; traiter leur conservation et leur intégration d'abord. Ne pas supprimer le checkout principal ou un worktree de contrôle actif.
- Rendre compte de la fermeture et des éléments conservés. Si elle reste impossible, nommer le consommateur, les fichiers ou la preuve manquante et garder cette étape ouverte ; ne pas annoncer le cycle terminé.

## Documentation et exemples de configuration

Le mainteneur demande un manuel utilisateur du produit complet, en **anglais et français**, organisé en guides par contexte : local, fournisseurs IA, Keycloak, inférence locale et entreprise. `README.md` est la version anglaise ; `README.fr.md` est sa version française. Les deux versions proposent les mêmes contrats, exemples et commandes. L'index du manuel explicite son périmètre de produit cible ; l'avancement réel, les preuves et les écarts d'implémentation restent dans `docs/engineering/`, sans être transformés en réussite.

**Un changement de contrat met à jour dans le même lot les guides anglais/français, les fichiers de configuration et les commandes concernés.** Les exemples `.env.exemple.*` et leurs équivalents typés doivent désigner leur consommateur, leurs priorités et leurs valeurs publiques ; aucun secret réel, option silencieusement ignorée ou endpoint supposé livré. La documentation est un contrat à implémenter, pas une preuve de fonctionnement.

Seuls les tests pertinents du produit sont distribués. Les essais auxiliaires Keycloak, Qwen et du générateur d'AC restent locaux, exclus du suivi par `.gitignore`, avec leurs preuves conservées hors de la distribution. Ne plus les ajouter ou les pousser. Les régressions de sécurité, API, broker, runtime et autres comportements du produit restent suivies. Une instruction d'exclusion Git n'autorise pas l'effacement des fichiers, preuves, volumes ou de l'historique existants.

Le mainteneur demande des commits et push réguliers après les lots cohérents, validés et relus. Utiliser le dépôt distant configuré, préserver son historique et exclure secrets, configurations privées, bases, volumes et artefacts locaux sensibles. Un checkpoint de développement ne constitue pas une release qualifiée.

## Commandes existantes

À la racine, avec la toolchain de `rust-toolchain.toml` :

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
CARGO_INCREMENTAL=0 cargo test --locked
cargo build --release --locked
```

Dans `front/`, avec Node 24 pour reproduire la validation de référence :

```sh
npm ci
npm test
npm run build
```

Le parcours `npm run test:browser` requiert Playwright et Chromium disponibles. Le test `runtime_smoke` est ignoré par défaut et exige un vrai moteur, les images et le gateway démarré. Les procédures exactes sont dans `docs/engineering/TEST_STRATEGY.md` et `docs/operations.md`. Ne jamais compter un test ignoré comme une réussite.

## Skills de projet

| Besoin | Skill |
|---|---|
| Vérifier Rust, front, API ou une correction | `ai-guard-verify` |
| Qualifier Docker/Podman et le scénario local à 3 workers | `ai-guard-qualify-runtime` |
| Examiner une frontière de sécurité | `ai-guard-security-review` |
| Évaluer une candidate à la production | `ai-guard-release-review` |

Les emplacements attendus sont `.agents/skills/` pour Codex et `.claude/skills/` pour Claude ; ces noms ne prouvent pas leur présence dans le checkout. Les copies, lorsqu'elles existent, doivent rester identiques. Claude les appelle avec `/nom-du-skill` ; Codex avec `$nom-du-skill` lorsque la version installée les découvre. Si la découverte échoue, lire explicitement le `SKILL.md` concerné lorsqu'il est présent et signaler que le chargement automatique n'a pas été confirmé. Si le fichier manque aussi, signaler son absence et poursuivre les travaux indépendants avec les contrats ; ne pas prétendre avoir appliqué un skill absent.

Les [skills Matt Pocock installés dans le projet](docs/agents/README.md) complètent cette méthode. Utiliser `diagnosing-bugs` pour un défaut difficile à isoler, `tdd` pour une régression ou une tranche fonctionnelle qui exige un test utile, et `code-review` pour les revues sur les deux axes contrat et règles de code. Les contrats d'ai-guard et le périmètre confié à l'agent s'appliquent aussi aux actions proposées par un skill.

### Suivi des tickets

Les skills utilisent des [fichiers Markdown locaux](docs/agents/issue-tracker.md) dans `.scratch/` et les [cinq états de triage](docs/agents/triage-labels.md). Toute opération sur un suivi distant suit les autorisations de la tâche.

### Documentation du domaine

Les [sources du vocabulaire et des décisions](docs/agents/domain.md) sont les contrats, le plan et le journal de décisions existants.

## Production, infrastructure et comptes

La première qualification proposée est locale, à hôte unique, y compris les contrats multi-client avec 3 workers. Docker et Podman doivent être testés séparément ; une preuve Linux ne qualifie pas macOS/ARM64, ni un cluster Kubernetes. Le cloud exige en plus identité de workload, chiffrement des transports, politiques réseau réellement appliquées, reprise et autorité de comptage. Les versions réellement testées doivent être consignées.

La PKI du NAS est une intégration possible, pas une dépendance supposée. Aucun endpoint, compte, rôle, moteur, certificat ou accès NAS n'est confirmé par ce dépôt. Avant une opération réelle, demander au mainteneur les informations et l'autorisation nécessaires selon le guide PKI. Continuer les travaux locaux sans inventer ces valeurs. Ne jamais désactiver la vérification TLS pour contourner un problème.

La licence open source retenue est Apache-2.0, dans `LICENSE`. Le canal privé de signalement des vulnérabilités est GitHub Security Advisories du dépôt, décidé par le mainteneur le 21 novembre 2026. La procédure est dans [SECURITY.md](SECURITY.md). Le signalement privé ouvert aux tiers sera activé au passage public du dépôt. Ne pas inventer un propriétaire, une adresse de contact, un dépôt distant, un certificat ou une autorisation.

## Définition de terminé

Une tâche est terminée lorsque son comportement est implémenté, ses erreurs et états incomplets gérés, son parcours utilisable avec des données réelles, ses tests pertinents exécutés, sa documentation à jour et sa revue traitée. Une release n'est qualifiée que si tous les gates applicables du périmètre déclaré ont une preuve acceptable et que les écarts bloquants sont fermés. Réduire le périmètre d'une preuve ne réduit pas le périmètre du produit demandé.

Inscrire le résultat dans le registre. Un lot intégré dont la branche ou le worktree est encore à retirer reste en clôture avec une action et un propriétaire.

Rendre un bilan : **changements ; commandes et résultats constatés ; critères acceptés ; limites ; blocages précis**. Séparer `PASS`, `FAIL`, `BLOCKED`, `NOT_RUN` et `NOT_APPLICABLE` justifié. Citer les sources officielles pour les faits externes et les fichiers pour les faits du dépôt.

Les instructions et skills guident les agents. Les garanties doivent être appliquées par le code, les permissions, les politiques et les contrôles de validation ; la présence de ce fichier n'est pas une barrière de sécurité.

Les réglages personnels d'outillage, chemins de machine et blocs de mémoire de session appartiennent à la configuration locale des agents. Ne pas les injecter dans ces consignes communes ni les traiter comme des exigences du produit.
