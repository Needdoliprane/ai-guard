# Décisions d'industrialisation

Journal de décisions datées, distinct des preuves de livraison. Les compléments les plus récents remplacent les choix antérieurs incompatibles ; les entrées historiques restent conservées. Les exigences actuelles d'identité, de configuration et de découverte sont regroupées dans le [contrat canonique](../sso.md), celles des vues dans [ui.md](../ui.md). L'avancement est dans [CURRENT_STATE.md](CURRENT_STATE.md), avec les résultats de [VALIDATION.md](VALIDATION.md).

## 6 décembre 2026 — socle d'exécution universel AI-Guard + Unleash (AIFM, Hector B2C/B2B et Local Pro)

Par décision du mainteneur du 6 décembre 2026 (arbitrage complet `/grill-me`, 6 branches), **`ai-guard` et `Unleash` deviennent le socle universel d'exécution agentique, de sandboxing, de décision d'actions (`GuardPort v1.1` + Jev) et de contrôle réseau (`Egress Control`)** commun à **AIFM**, **Hector On-Premise (`edition-aifm-onprem`)**, **Hector Cloud B2C (`edition-cloud-b2c`)** et **`Hector Local Pro`**, en complément de la voie rapide RAG directe (`AIFM C10/C11/C14`).

1. **Ancrages de gouvernance co-versionnés (4 dépôts séparés)** :
   - `ovpt-aifm@0a2d7c5c2e3a27ddb61e09cd7e02cf1b5084f5b4` (`docs/adr/0011-socle-execution-ai-guard-unleash.md`, `docs/specs/worker-execution-v2.md`, tickets `AIFM-031` et `AIFM-032`, mandat amont `docs/agents/prompt-ai-guard-execution-v2.md`) ;
   - `ovpt-hector@b7c015d1a374c9384c84b14ff68029e38408a42e` (`docs/adr/0007-hector-front-b2c-sur-aifm.md`) ;
   - `Unleash@0c11887f56e8e0aad28d39539d306565909e4da7` (`.claude/architecture/adr/ADR-25-universal-aifm-hector-execution.md`, `.claude/specs/worker-missions-v2.md`).
2. **Invariants `AGENTS.md` strictement préservés** :
   - **Autonomie Mode 1 Standalone (Apache-2.0)** inchangée sans `--aifm-config` ni `--guard-v1-config` (`owned_sources` SQLite Store15/16 et MySQL owned 14/15 sans DDL supplémentaire, `/api/v1/installations/*` et `/v1/*` fermés `404` sans en-tête `Allow`).
   - **Worker Zero-Secret** : aucune clé API LLM (OpenRouter, BYOM client) ni aucun token OAuth utilisateur ne pénètre jamais dans un Pod ou worker `Unleash` (inférence par relais mTLS `AIFM C14` décompté dans `C11` ; effets externes par `ActionBroker → GuardPort v1.1 + Egress Control → Tool Proxy C15/Hector`).
   - **Zéro Legacy pré-V1 et honnêteté de qualification** : aucune réintroduction des credentials techniques partagés retirés, conservation intacte des preuves et entrées historiques datées, version produit maintenue à `v0.0.1` sans tag, et **aucune déclaration « production-ready »** — la présente décision est un contrat d'architecture pré-V1 et n'atteste aucune qualification runtime (`G05` et `G11` restent ouverts jusqu'aux preuves réelles sans mocks).
3. **Binaire unifié `agentsandbox`** : le binaire Rust unique intègre déjà Mode 1 Standalone (`owned_sources`), Mode 2 AIFM (`src/aifm/`, `src/api/aifm.rs`), Mode 3 GuardPort v1/v1.1 (`src/guard_v1/`, `src/api/guard_v1.rs`, `src/guard_v1/approval.rs` + TLS 1.2+/1.3 & mTLS), Egress Control Plane (`src/api/egress.rs`, `src/api/egress_policy.rs`) et Multi-tenancy (`src/tenancy.rs`).
4. **Feuille de route en 4 lots** :
   - **Lot 1 (`AIFM-031`, priorité #1)** : alignement de gouvernance, unification sur `main` et remise de la fiche [AIFM_031_HANDOFF.md](AIFM_031_HANDOFF.md) pour le premier banc réel sans mocks (`AIFM C12` + `ai-guard` + `Unleash`) ;
   - **Lot 2 (`AIFM-031`, `HREQ-28`)** : boucle `GuardPort v1.1 (approval_v1) ↔ AIFM C15`, transition `SUSPENDED_FOR_APPROVAL` avec destruction prouvée du Pod 1 + libération immédiate de quota, reprise sur Pod 2 éphémère (nouvel `Pod UID`), et kill-switch réel sur révocation (`/v1/revocations` / annulation Mode 2) ;
   - **Lot 3 (`AIFM-032`, `HREQ-03`)** : durcissement Cloud multi-tenant **`1 Pod = 1 tentative`** d'un seul tenant (`gVisor`/`Kata`, zéro réutilisation inter-tenants), warm-pool optionnel de Pods vierges (`< 2–3 s`), et profil egress dédié `unleash-browser` (`web_research`) + relais `C14` (anti-SSRF strict) ;
   - **Lot 4 (`AIFM-032`, `HCT-098`..`100`)** : profil de confinement local non interactif **`Hector Local Pro`** (macOS Apple Silicon + Linux, Docker/Podman rootless ou Seatbelt/bubblewrap+seccomp) garantissant `allow_external=false`.

Références : [ADR — Socle d'exécution universel AI-Guard + Unleash](ADR_UNIVERSAL_EXECUTION_V2.md) · [Fiche de remise Lot 1 `AIFM-031`](AIFM_031_HANDOFF.md) · [Contrat d'architecture](ARCHITECTURE_CONTRACT.md#socle-dexécution-universel-ai-guard--unleash-décision-du-6-décembre-2026).

## 6 décembre 2026 — broker `owned_execution` avec fournisseurs gérés (`providers_file`) et egress médié P1/G05 (`network: none`)

Le mainteneur arbitre en 7 points le lot **`feat/broker-owned-providers-egress`** (intégré sur `dev`, puis promu vers `main` avec les Lots 1 à 4 sur directive du 6 décembre 2026, en conservant la version `v0.0.1` sans tag ni release publique) afin de fermer le chemin natif complet `agentsandbox broker serve` avec clients IA gérés Codex CLI et Claude Code sur egress médié P1/G05 :

1. **Périmètre natif fermé (`Q1`)** : ouvrir sur les profils `owned_execution: true` le parcours complet `managed_clients: true` + `providers_file` + egress médié P1/G05 (`broker_proxy_v1` + `egress_resolver`) avec qualification E2E réelle Codex API et Claude Code API. L'optimisation du cold-build VM Podman et la qualification manuelle des abonnements OAuth restent hors de ce lot.
2. **Politique réseau stricte (`Q2`)** : **`network: none` + egress médié P1/G05 uniquement** (`policy_profile: "observe"`, proxy egress Rust hors worker `broker_proxy_v1` + `egress_resolver` approuvé). `network: bridge` demeure explicitement refusé fail-closed sur tout profil `owned_execution: true`.
3. **Mode d'exécution (`Q3`)** : mode **`batch`** complet sur egress médié P1/G05 (lancement Codex/Claude API depuis le dashboard via `broker serve`, hooks d'activité observés, export audité vers destination neuve). Le couplage **`conversation` (`SendSessionMessage`) + egress médié** reste explicitement refusé dans ce lot et reporté à un lot dédié.
4. **Moteurs & authentification (`Q4`)** : parité complète **Docker** et **Podman rootless** sur le même chemin `held_worker` + `egress_owner` (`docker_minimal` / `podman_minimal`), prise en charge du contrat complet `providers_file` (`api` et `subscription`, sans jamais basculer silencieusement d'un abonnement vers une clé API facturée) et qualification E2E réelle **Codex API (`gpt-6-luna`)** et **Claude Code API (`claude-haiku-5-5` exact)** sur Docker et sur Podman rootless.
5. **Ergonomie `Makefile` (`Q5`)** : cibles clés en main **`broker-docker-local`**, **`broker-podman-local`**, **`broker-allow-session-egress`**, **`down-broker-docker-local`** et **`down-broker-podman-local`** déléguant toute logique aux sous-commandes Rust dédiées (`agentsandbox broker init-local` et `agentsandbox broker allow-egress`), provisionnant le matériel privé `0700`/`0600` prêt à lancer Codex et Claude depuis le dashboard local et vérifiées de bout en bout.
6. **Options fermées (`Q6`)** : **`manual_credential_file`** et **`relay`** demeurent explicitement refusés fail-closed sur `owned_execution: true` dans ce lot (imposition de `providers_file` structuré + `managed_clients` + egress médié uniquement).
7. **Flux Git & synchronisation NAS (`Q7`)** : développement sur `feat/broker-owned-providers-egress` issue de `dev`, fusionnée dans `dev` et poussée sur `origin/dev` après passage complet des tests unitaires, lints et E2E réels, puis promue dans `main` avec les Lots 1 à 4 (version maintenue à `v0.0.1` sans tag) ; clone NAS du mainteneur synchronisé.

Références : [état courant](CURRENT_STATE.md) · [preuves du 6 décembre 2026](VALIDATION.md#6-décembre-2026--parcours-broker-owned--fournisseurs-gérés--egress-médié-p1g05-featbroker-owned-providers-egress) · [egress P1](EGRESS_CONTROL.md#état-de-la-verticale-broker_proxy_v1-sur-broker-owned-au-6-décembre-2026) · [gates G05/G07](PRODUCTION_READINESS.md).

## 2 décembre 2026 — intégration AIFM-023 (Kubernetes, Unleash) et dualité Standalone / composant AIFM

Le mainteneur tranche pour le ticket **`AIFM-023`** l'architecture duale d'ai-guard à partir du **même binaire Rust unique (`agentsandbox`)**, sans fork et sans affaiblissement des invariants V1 :

1. **Invariant de dualité explicite (Mode 1 Standalone vs Mode 2 Composant d'AIFM)** :
   - **Mode 1 — Standalone (« PC de Michel » / poste local autonome)** reste le fonctionnement par défaut lorsque `--aifm-config` est omis (`GatewayState.aifm == None`). Il conserve zéro dépendance à AIFM ou Kubernetes, ses stores `owned_sources` V1 (SQLite Store15/16 ou MySQL owned 14/15), son identité locale nominative ou OIDC facultatif, son dashboard 360° et ses brokers Docker/Podman rootless (`docker_minimal` / `podman_minimal`). Toutes les routes `/api/v1/installations/{installation_id}/...` échouent fermé (`404` / indisponible) en Mode 1.
   - **Mode 2 — Composant d'AIFM (AIFM-023, Kubernetes & Unleash)** s'active exclusivement par l'option opt-in `--aifm-config <path>` sur le même gateway. Il expose les huit routes de contrôle machine scopées `/api/v1/installations/{installation_id}/...` authentifiées par des credentials machine bornés (`Read`, `PolicyAdmin`, `MissionOperator`), distincts des identités humaines, absents des workers et ne restaurant aucun des jetons legacy retirés `runner`/`viewer`.
2. **Store SQLite compagnon Mode 2 — zéro changement DDL sur Store15/16** : afin de protéger intégralement le format SQLite Store15/16, les preuves G06 et les guides opérateur Standalone, le Mode 2 persiste ses révisions de politiques, activations CAS (`ArcSwap`), décisions durables, intentions pré-CREATE, observations indépendantes (`job_uid`/`pod_uid`), révocations d'admission et reçus de nettoyage dans un **store SQLite compagnon dédié**. Aucune modification DDL n'est apportée à Store15/16 ni à MySQL owned 14/15.
3. **Confinement Kubernetes `batch/v1` Job + `core/v1` Pod et gVisor obligatoire pour `j05`** : le backend Mode 2 impose `parallelism: 1`, `completions: 1`, `backoffLimit: 0`, `restartPolicy: Never`, `automountServiceAccountToken: false`, durcissement non-root / rootfs lecture seule / `capabilities.drop: ["ALL"]`, images épinglées `@sha256:...`, séparation des contextes bootstrap (egress C12 + jeton projeté court audience AIFM) et métier (`deny-all`, aucun jeton), suppression préconditionnée par `preconditions.uid` avant libération de quota, et refus immédiat **`503 SANDBOX_NOT_QUALIFIED`** (0 Job créé) si la `RuntimeClass` gVisor manque pour `j05`.
4. **Autorisation de validation simulée/mockée en première étape, avant cluster réel** : le mainteneur autorise le développement et la vérification initiale des onze scénarios d'acceptation AIFM-023 contre des pairs HTTP/TLS **simulés/mockés** pour Kubernetes, AIFM C12 (`ab422e31` + contrat prévu `claim-start` `emit_once`/`already_consumed`) et Unleash (`c6ce57da`), avant l'exécution sur cluster Kubernetes réel et machines séparées. Conformément aux règles d'honnêteté du dépôt, ces essais simulés restent explicitement étiquetés **simulés/mockés** et ne qualifient pas le gate **G11**, qui demeure **`BLOCKED`** jusqu'à qualification complète sur cluster réel avec gVisor et interopérabilité inter-machines.

Références : [spécification canonique AIFM-023](../aifm-integration.md) · [fiche de retour AIFM-023](AIFM_023_HANDOFF_RETURN.md) · [matrice d'acceptation](TEST_STRATEGY.md#intégration-aifm-023-kubernetes-et-unleash--matrice-dacceptation).

## 29 novembre 2026 — retrait du Legacy, Kubernetes natif et copyright

Le mainteneur constate qu'aucune V1 n'est déployée : « pas de legacy,
je ne veux pas de legacy ». Aucune compatibilité historique n'est à
maintenir. Le chemin produit V1 est natif et owned : stores neufs
(SQLite Store15/16, MySQL owned 14/15), gateway owned, identité
nominative locale ou OIDC et protocoles broker V2. Le mainteneur
demande de **retirer le code Legacy maintenant**, dans un lot de
suppression relu, avant de poursuivre les gates. Sont concernés les
formats et migrations antérieurs au natif, l'adoption de sources, le
runner et les clés partagées historiques, le protocole enforcer et le
gardien Legacy, les entrées non scopées et leurs tests. Une capacité
qui n'existe que par le Legacy est reconstruite en natif avant sa
suppression. Une entrée supprimée qu'un client pourrait encore
appeler est remplacée par un refus explicite fail-closed. Les critères
et échecs propres au Legacy deviennent `NOT_APPLICABLE` pour la V1,
avec la justification de cette décision. Les preuves datées restent
consultables. Cette décision prolonge celle du 28 novembre sur
l'initialisation native du stockage.

Le mainteneur approuve pour G11, sur le format natif V1, sans DDL
hors création neuve : une autorité Kubernetes par grant owned (B1),
l'admission des réservations Kubernetes V2 sur Store15/16 par les
seules entrées scopées owned (C1) et l'installation du ledger
d'effets, quatre tables et leur genèse, à la création du store natif
(D1). Il approuve aussi l'activation native de l'autorité d'exécution
`lease.active`, qui ne provenait que de la migration Legacy (F). Elle
sert aussi G04 et G09. Le catalogue MySQL owned neuf reçoit la même
famille d'effets.

Le titulaire du copyright est `Needdoliprane`, année 2026, inscrit dans
`NOTICE`. L'annexe de `LICENSE` reste le texte Apache-2.0 d'origine.

Pour G07, un seul essai réel Claude Code TTY en mode API est autorisé,
avec `claude-haiku-5-5` exact, une session bornée et à deux tours, et
la clé du `.env` transmise par le handoff privé du contrôle. Le
conducteur doit avoir été requalifié hors ligne auparavant. Les
abonnements restent joués par le mainteneur.

Pour G05/E3 en mode owned, le mainteneur retient l'opération owned
dédiée de réservation proposée dans `G05_E3_BOOTSTRAP_PROPOSAL.md`.
Elle est habilitée pour le tenant. Une seule opération du Store
revalide sous l'epoch le sujet broker et le grant, applique la décision
d'exécution et engage atomiquement quota et attribution. Elle rend
ensuite un reçu rejouable identifié par séquence et empreinte, et une
divergence produit un conflit. Le port de présence garde son périmètre.
La variante d'une preuve broker jointe à la route du contrôle n'est pas
retenue.

Pour G06 MySQL owned, le compte d'exécution du gateway reçoit DML,
TRIGGER, EVENT et SHOW_ROUTINE. Le gateway vérifie à chaque ouverture
l'absence de trigger, d'event et de routine étrangers. Ces droits
permettent aussi d'en créer ; les guides le signalent avec les mesures
de durcissement associées. La coordination retient en outre, dans le
contrat de stockage : l'identité, les workloads et le registre broker
dans le catalogue owned 14/15 ; une liaison physique MySQL
`{server_uuid, schéma canonique, hôte, port}` dans la closure de la
source humaine, couverte par son empreinte et par chaque incarnation,
avec le reçu d'ancre de la publication ; et un classement fail-closed
des erreurs SQL. Un deadlock ou un dépassement d'attente de verrou
annule la transaction et ferme l'epoch, puisque le verrou exclusif de
la source exclut tout écrivain concurrent attendu.

L'inventaire du Legacy établit que le gateway owned ne sert encore
qu'environ trente opérations sur cent dix. La session (réservation,
lancement, STOP, terminal, export), l'ingestion d'événements et la
décision, le SSE, le relais, les workloads, les décisions egress, la
rétention, le SSO complet et MySQL servi par le gateway n'existent que
par le Legacy. Le mainteneur retient donc un **retrait capacité par
capacité**. Partent d'abord la fabrique de tests native, l'adoption et
les conversions hors ligne, puis les migrations du ledger
d'authentification. Chaque tranche suivante (gardien Legacy, runner
historique, gateway non owned, front viewer) part dès que sa capacité
native existe et passe ses tests. Aucun nouveau code ne vise un chemin
Legacy. Les preuves obtenues sur le chemin Legacy, dont le PASS de G10,
ne qualifient pas le chemin natif et doivent être rejouées.

Le mainteneur retire aussi **les credentials techniques `runner` et
`viewer`**, y compris de l'enveloppe privée owned : fichiers de clés
partagées créés par `init`, connexion dashboard par jeton viewer et
`--viewer-token-file`. Le contrôle de confiance s'authentifie par le
binding broker owned et par des identités nominatives d'opérateur. Les
politiques egress, l'intégrité et les commandes opérateur passent par
ces identités. Le format SQLite 14, produit seulement par conversion,
sort du produit ; MySQL owned 14 et 15 reste. Le broker n'emploie que
le gardien Full3.

Pour la session native, le mainteneur crée une capacité distincte
`StopSession`, au même titre que `LaunchSession` et
`SendSessionMessage`. Elle est accordée par défaut à l'initiateur de la
session, peut être attribuée par un administrateur du tenant, est
appliquée côté Rust et auditée. Il conserve aussi un arrêt local
d'urgence par IPC, réservé à l'utilisateur OS du broker. Cet arrêt
inscrit `CancelRequested` au journal du broker avec l'attribution
`trusted_control_local` (declared) et est rapproché de l'audit central
au retour du gateway. Il ne permet que l'arrêt : jamais de démarrage,
d'export ni d'approbation. La coordination retient en outre un ensemble
fermé `OwnedBrokerExecutionOperationV1` (profil
`broker_execution_owned_v1`) pour les opérations owned d'exécution. Il
comprend la réservation, la décision initiale dérivée par le gateway à
partir du matériel de lancement, les transitions, arms, claims,
helpers, l'export, les événements et l'activité fournisseur. La cible
de lancement V2 est un enregistrement de catalogue sans DDL.

Sur la restauration, le mainteneur tranche : « pas de rétro-compatibilité, on avance ; le logiciel n'est pas distribué ; tu peux faire sauter les bases pour avancer ». Aucune compatibilité n'est due entre builds de développement. Le protocole successoral de remise en service d'une copie SQLite restaurée, proposé dans `G06_OWNED_SQLITE_RESTORE_PROPOSAL.md`, n'est pas retenu pour la V1, qui livre la sauvegarde vérifiée. Les bases locales de développement et de recette sont jetables et peuvent être remises à zéro. Les secrets, configurations privées et preuves conservent leur périmètre.

Pour la déconnexion owned, le mainteneur retient la révocation d'abord. Une action qui retire un accès, comme une déconnexion ou une révocation, n'est jamais bloquée par un audit indisponible. La session locale et ses contextes sont retirés et la réponse indique `audit: unavailable`. L'événement de clôture est rattrapé au retour de l'audit. La règle « un audit indisponible bloque l'action » reste entière pour toute action qui ouvre, étend ou exerce un accès.

Sur les formats natifs, les mutations d'identité ne sont plus attribuées
à `LegacyControl{Runner}`. Un acteur fermé `TrustedControl`
(composants `Installer` et `SessionLaunch`, attribution déclarée) le
remplace. Ce n'est jamais un credential, et aucun chemin
d'authentification ne le produit. `LegacyControl` est refusé en écriture
et au rejeu sur Store15/16. L'opérateur initial est par défaut
administrateur du tenant : lecture et gestion des appartenances et des
grants, lecture de la configuration, capacités personnelles d'usage.
La liste exacte est inscrite au manifeste d'installation et à l'audit.
La création en ligne de comptes et de credentials par un humain reste
un écart ouvert : ils sont provisionnés hors ligne par le contrôle de
confiance.

Précision du mainteneur, le même jour : le jeu par défaut de l'opérateur
initial comprend aussi les lectures seules des métadonnées du tenant et
des registres des brokers et des workers (`ReadTenantMetadata`,
`ReadBrokerRegistry`, `ReadWorkerRegistry`), pour que la vue
d'administration à 360° soit complète. L'option d'installation
`--initial-operator-capabilities` enregistre un jeu exact et explicite de
capacités connues : l'approbation des lancements (`ApproveLaunch`), celle
des sorties réseau (`ApproveEgress`) et l'export ne sont accordés que si
l'installateur les ajoute. Ce jeu est inscrit au reçu d'installation, au
rapport de la commande et à l'audit. Motif : sur un format natif, seule
une personne qui les détient peut déléguer ces capacités d'approbation ;
sans ce point d'entrée, personne ne pourrait jamais approuver un
lancement ou une sortie réseau.

Autre décision du mainteneur, le même jour, sur les effets d'une session
lancée par SSO : lorsque le broker agit ensuite pour l'initiateur
(réservation, démarrage, envoi) sans jeton humain, le gateway revérifie,
avant chaque effet, l'appartenance de l'initiateur en base **et** sa
session OIDC toujours admise (ni déconnectée, ni expirée), avec le
plafond de capacités enregistré au lancement. Une déconnexion ou une
expiration arrête les effets futurs d'une session SSO ; après un
redémarrage du gateway, une session OIDC non réadmise ne permet plus
d'effet (fail-closed). Pour une identité locale, l'appartenance et le
contexte personnel courants s'appliquent seuls.

Décision du mainteneur, le même jour, sur l'intégrité à l'ouverture d'une
base de tenant (SQLite ou MySQL) : chaque ouverture revérifie toute la
chaîne avant tout effet, sans témoin de tête vérifiée conservé hors de la
base. Le nombre de passages complets est réduit (une ou deux par
ouverture, hors de tout epoch) sans changer cette garantie ; aucune
vérification complète n'est tenue sous l'epoch d'écriture. Le coût
d'ouverture croît donc avec la taille de la base. La détection d'une copie
plus ancienne restaurée ou d'une troncature cohérente reste hors périmètre
de la V1 et figure comme limite publiée.

Décision du mainteneur, le même jour, sur le règlement d'un worker owned
bloqué : un worker dont le démarrage n'a jamais été réclamé, et dont
le broker a été révoqué alors qu'un objet runtime peut exister, garde
sinon son quota et empêche l'activation du tenant. Un opérateur nominatif
peut le régler après avoir constaté l'absence ou le retrait de l'objet
runtime. Le règlement libère le quota par une transition auditée, avec sa
preuve, sa provenance et l'identité de l'opérateur. Il exige une
**capacité dédiée** de règlement d'exécution, distincte de la gestion des
grants et de `StopSession`. Elle est accordée par défaut à l'opérateur
initial, comme les autres capacités d'administration, et attribuable par
un administrateur du tenant. Un worker `Reserved`, sans objet runtime,
est réglé juste après la révocation de son broker, dans une transaction
distincte qui ne bloque jamais la révocation, puis rattrapé à
l'ouverture suivante si ce règlement a échoué.

Précision du coordinateur, le même jour, en application de ces règles :
`StopSession` est une capacité personnelle d'usage. Elle fait partie du
jeu par défaut de l'opérateur initial, qui ne la contenait pas faute
d'exister encore. Sans elle, le plafond de délégation empêcherait un
administrateur du tenant de l'attribuer (`AGENTS.md`, §Sessions).
L'export et les approbations restent sur option.

La coordination passe à Claude Code seul, à la demande du mainteneur,
qui arrête Codex. Les worktrees et branches de Codex sont repris à
partir de leur état Git.

## 29 novembre 2026 — interdiction du Legacy jusqu'à la V1 disponible

Le mainteneur demande d'inscrire dans la gouvernance « qu'il est interdit d'avoir du legacy, historique etc. tant que la V1 n'est pas dispo ». Cette décision durcit l'[entrée du jour sur le retrait du Legacy](#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright) : jusqu'à la V1 disponible, le produit ne contient ni Legacy, ni historique, ni compatibilité avec un état antérieur, sous aucune forme (code, tests, fixtures, formats, migrations, adoption, modes, profils, options, alias, chemins « historiques », replis, guides d'usage). Le Legacy encore présent est une dette de retrait, retirée capacité par capacité selon la même entrée ; aucun lot n'en ajoute, n'en étend ni n'en dépend, et la V1 ne peut pas être déclarée disponible tant qu'il en reste. Les enregistrements datés (registre des travaux, décisions, preuves) ne sont pas du produit : ils restent conservés selon l'invariant de non-destruction, sans être présentés comme l'état courant. La politique de compatibilité postérieure à la V1 sera décidée par le mainteneur. Règle sans date dans `AGENTS.md`, §Périmètre V1, et `CLAUDE.md`.

## 29 novembre 2026 — complément de coordination

Complète l'[entrée du jour](#29-novembre-2026--retrait-du-legacy-kubernetes-natif-et-copyright). Le coordinateur unique, Claude Code, porte les affectations, l'intégration, le push, le registre canonique dans le checkout principal et la fermeture des ressources. Les worktrees et branches de Codex sont repris depuis leur état Git, après commit de son travail non commité. Avant toute reprise ou affectation, le coordinateur vérifie qu'aucun autre coordinateur n'écrit encore : date du registre, écritures récentes dans les worktrees, processus Cargo et pushes récents. Un doute se soumet au mainteneur.

Pour la compilation, des lots concurrents utilisent chacun leur propre build-dir et leur propre cible, avec créneaux et espace disque bornés : un build-dir partagé sérialise les builds et fait s'écraser des exécutables de test de sources différentes sous le même nom. L'exécutable probant est localisé par `--message-format=json` et copié avec son empreinte avant exécution. Cette règle prime sur le cache commun de `WORKSPACE_LIFECYCLE.md` (§Ouvrir, point 3) jusqu'à sa révision. Des worktrees compatibles utilisés l'un après l'autre peuvent garder ce cache commun.

## 29 novembre 2026 — gouvernance des agents simplifiée

À la demande du mainteneur (« harmoniser le .claude, le simplifier ; il y a beaucoup d'historique, un mélange de choix, arbitrages »), la coordination retient :

- `AGENTS.md` ne porte que les règles durables et neutres vis-à-vis de l'outil, chacune énoncée une fois, avec un lien vers le contrat canonique et vers la décision datée. Les arbitrages datés restent dans ce journal ; l'avancement et les preuves restent dans `CURRENT_STATE.md`, `VALIDATION.md`, `WORK_TRACKING.md` et `AUDIT_FOLLOWUP.md`.
- `CLAUDE.md` importe `AGENTS.md` et n'ajoute que les points propres à Claude Code. Les correspondances par outil (Luna, GPT-6.2 Astra, Daybreak, invocation des skills) tiennent dans une section courte d'`AGENTS.md`.
- `PROMPT_PRODUCTION.md` devient un renvoi sans règle propre ; ses nuances absentes d'`AGENTS.md` (mode local sans compte cloud obligatoire, authentification dans les parcours, autorité de facturation à démontrer, preuves propres à Linux x86_64 et à macOS ARM64) y sont reprises ; la mise en garde sur les neuf vues de consultation existantes reste portée par `ui.md`. `.claude/rules/storage.md` résume le contrat de stockage, qui doit recevoir les règles MySQL owned du 29 novembre.
- Le tableau des skills `ai-guard-*` est retiré : ces skills n'ont jamais existé. Les procédures correspondantes sont dans `TEST_STRATEGY.md`, `LOCAL_CLOUD_TESTS.md`, `AUDIT_FOLLOWUP.md` et `RELEASE_CHECKLIST.md`.
- Aucune obligation n'est retirée. Les règles encore absentes de leur contrat canonique (exception d'audit, `StopSession`, arrêt local d'urgence, règles MySQL owned, interdictions de fermeture des worktrees) restent énoncées dans `AGENTS.md` jusqu'à l'alignement de ces contrats.
- Suite, même jour : les contrats canoniques portent désormais ces règles (`ARCHITECTURE_CONTRACT.md` §Audit indisponible et retrait d'accès, §Pilotage et arrêt des sessions, §Comptes et contrôles MySQL owned ; `SESSION_CONTROL` FR/EN §Arrêter une session ; `WORKSPACE_LIFECYCLE.md` §Ouvrir et fermeture ; `docs/sso.md` et `SSO_OIDC.md` pour la déconnexion révocation d'abord). `AGENTS.md` n'en garde qu'un résumé contraignant avec lien ; les clauses provisoires de préséance sont retirées. Un `StopSession` envoyé par le gateway n'est pas une action de retrait d'accès au sens de l'exception : il passe par l'événement d'audit ; avec un audit indisponible, il répond `audit_unavailable` et le repli est l'arrêt local d'urgence.

## 28 novembre 2026 — initialisation native du stockage V1

Le mainteneur demande une première installation sur une base neuve. Le
gateway initialise directement le catalogue et les genèses du profil V1
choisi. Les migrations de données en place, l'adoption des formats
hérités et la reprise des migrations interrompues quittent le périmètre
de cette version. Cette décision remplace le raccord de migration
Source16 par superviseur comme prérequis V1. Les preuves datées des
travaux antérieurs restent disponibles.

La recette part d'un emplacement neuf et privé. Elle démarre le gateway
normal, exerce un premier usage avec le CLI et une identité du tenant,
vérifie le reçu et l'audit, puis rouvre la même base après un arrêt
ordinaire. Les bases incompatibles ou partiellement initialisées sont
refusées sans mutation. Les plafonds E2 explicites par tenant, le STOP,
la reprise des sessions, la rétention et la restauration du format V1
gardent leurs critères. Les profils SQLite et MySQL TLS et mTLS
conservent chacun leurs preuves propres.

Le mainteneur a déclaré jetables les données locales de travail
actuelles et autorisé leur remise à zéro. Cette action locale se limite
à la base identifiée de l'installation et à ses fichiers SQLite associés.
Les secrets, configurations, volumes de preuve et environnements
distants gardent leur propre périmètre.

## 28 novembre 2026 — escalade des blocages techniques et mandat obligatoire

À la demande du mainteneur, un blocage technique établi est confié systématiquement à un sous-agent du modèle le plus capable, à l'effort maximal (GPT-6.2 Astra `max` sous Codex), avec un mandat borné. Les mandats indépendants partent en parallèle ; on exige un correctif vérifiable ou la dépendance précise qui le rend impossible, avec preuve et décision attendue (commit `601cac54`). La coordination précise, en application des règles de refus d'outillage, que l'escalade ne s'applique jamais à une opération refusée par l'outillage. Chaque affectation ou réaffectation suit un mandat écrit et transmis avant le premier outil du sous-agent : objectif et raison, périmètre, données et environnement, opérations, livrable et acceptation (commit `7db7f51c`). Règles sans date dans `AGENTS.md`, §Délégation.

## 16 novembre — sous-profil Source17 de fédération : code et tests locaux autorisés

Le mainteneur autorise le code Rust et les tests logiciels locaux du sous-profil fermé `broker_federation_native17_v1`, dans les processus Rust et la base SQLite par tenant existants. Le périmètre couvre de vrais producteurs pour une installation neuve et une installation Source17 déjà servie, avec sauvegarde, contrôle arrêté et audit ; Store, FD, approbations et gardes restent retenus jusqu'à publication sûre. Le format17 est conservé, sans format18 ni DDL au démarrage ; le refus des anciens lecteurs doit être démontré avant application.

La lecture de reprise D3 est limitée à `CommittedExact` ou `Unknown` : une absence dans un préfixe ne clôt pas un Pending encore commitable. La clôture négative administrative D3-A exige un droit dédié explicite et la preuve native du drain et du fencing exhaustifs de tous les writers concernés, puis la revalidation transactionnelle de la source, de la chaîne, de l'absence et du CAS. Elle porte son propre UUID, acteur et reçu ; elle ne prouve ni l'arrêt d'un worker ni un effet moteur.

Le checkpoint Full reste obligatoire ; une heartbeat seule ne termine pas le lot. Les preuves physiques locales ne deviennent jamais une autorité par JSON ou reçu distant. Cet accord ne permet aucune installation ou migration réelle, action cloud ou cluster, suppression de données, credentials ou volumes, ni lancement implicite de worker ou commande distante ; les epochs existantes restent inchangées. Il autorise le développement, sans constater une livraison ni une qualification production.

## 14 novembre — une version et un build communs, sans updater implicite

Le mainteneur fixe la version produit de développement à 0.0.1 et demande un
ensemble ai-guard aligné : Cargo est canonique, les racines package/lock frontend
concordent, le même digest de source publique préparée devient Build ID commun.
Un plan Rust le lit une fois puis passe version/ID/révision facultative aux
trois stages frontend/Rust contrôle et Rust worker, sans modifier la copie
scellée, Git vivant, horloge ou identifiant aléatoire. Révision 40/64 hex fournie
explicitement ; ID/données inconnus restent inconnus. Les versions propres des
clients IA, bases, protocoles et images de base restent indépendantes.

Les [identités publiques](../api.md#build-status) décrivent le composant local
ou le gateway fixe du dashboard ; elles ne donnent ni readiness ni accès tenant.
L'interface conserve son identité compilée et rend les décalages visibles avant
connexion. [Procédure EN](../setup/release/README.md#versions-and-updates) ·
[FR](../setup/release/README.fr.md#versions-and-updates).
Aucun daemon/updater, déploiement automatique ou remplacement de session n'est
ajouté. Les sessions admises gardent leur image immuable ; maintenance,
migrations et basculement restent des actions explicites distinctes.

Contrat lu sur `e0372db`, sans compilation/tests/images/rollout dans ce lot
documentaire. Les artefacts et preuves 0.1.0 historiques ne sont pas renommés ;
aucun gate production clos par cette décision ou ces métadonnées.

## 13 novembre — note de réalisation : adoption explicite des sources humaines

Dans les frontières Rust existantes, le gateway conserve legacy par défaut et propose un profil owned explicite. Les documents privés fermés lient identités, configuration et attentes physiques ; le coordinateur13→14/4→5 précède la publication. Chaque startup reprend les sources, planchers et CAS réels. L’enveloppe seule n’est pas une autorité. Prepare a des effets SQLite ; check reste une vérification de fichiers/métadonnées, sans admission Ready.

Le raccord fournit le producteur utile au startup sans nouveau service, stockage, permission humaine ou migration automatique. L’arrêt des anciens consommateurs reste une précondition attestée, sans fencing. Seuls GET identity/resources sont adoptés ; les autres opérations sensibles connues restent fermées avant les extracteurs legacy et une source voisine non lue reste inconnue. SSO, délégation, réseau et reprise restent des exigences ouvertes.

Cette note décrit une réalisation dans l’architecture existante ; elle n’autorise aucune nouvelle frontière ou action externe. [Preuves EN](evidence/2026-11-13/human-sources-operator/README.md) · [FR](evidence/2026-11-13/human-sources-operator/README.fr.md) : 107 fonctions uniques sur le même gel en deux campagnes 34 + 73, sans qualification production/runtime.


## 13 novembre — contrats egress descriptifs et framing fermé

Dans la direction C autorisée, le premier module logiciel expose des valeurs descriptives : `PolicyAllowed`, résolution de candidats validés et acceptation wire ne produisent aucune capacité de connexion. Le parser d’autorité est unique, ASCII et exact ; les formes non prises en charge sont refusées. Le préflight du payload est fermé avant appropriation variable, et la demi-fermeture rend le crédit inutilisé sans effacer les bytes déjà en queue.

`httparse 1.10.1`, déjà transitif et verrouillé, devient une dépendance directe ; aucune nouvelle version n’est téléchargée. Le framing historique V1/V2, les modes réseau, le bootstrap et les routes existantes ne changent pas. Les bornes de flux V1 restent fixes, sans promesse de mémoire physique ou de transport qualifié. Raccords Store/API, autorité source, réserves et migrations éventuelles exigent leur lot propre ; aucune table ajoutée clandestinement au format 14. [Contrats FR](EGRESS_SOFTWARE.fr.md), [EN](EGRESS_SOFTWARE.md) et [preuves](evidence/2026-11-13/egress-core-protocol/README.md).

## 13 novembre — direction C egress autorisée pour code et tests locaux

Le mainteneur accepte la [direction C et ses limites](EGRESS_CONTROL.md#décision-du-13-novembre-2026--code-et-tests-logiciels-locaux-autorisés) : réseau worker `none`, frontend loopback non fiable et sockets amont du broker Rust, après audit durable et admission egress distincte. L’accord couvre conception/code/tests logiciels locaux isolés ; aucune activation Internet, nouvelle campagne moteur, installation de capteur, MITM/PKI ou action cloud/cluster. Les anciens permis du relais ne deviennent pas des permis egress. Aucun nouveau service, stockage ni repli bridge n’est introduit par cette décision.

Noyau de politique et protocole/frontend ont des propriétaires de fichiers séparés. L’intégrateur conserve les contrats transverses, Store/API/runtime et les preuves de composition. Ce découpage ne réduit pas la cible : audit avant connexion, révocation/expiration, interdictions contextuelles, visibilité des tentatives directes, limites HTTPS/Web/MCP et qualifications réelles restent obligatoires. Aucun gate global fermé.

## 12 novembre — ports business empruntant la source humaine retenue

Dans la frontière Rust/SQLite existante, les nouvelles variantes privées des méthodes Store reçoivent le vrai accès retenu et l’epoch Core emprunté, puis réutilisent les transactions Business et les validations existantes. Le chemin legacy ne devient pas un repli du format14. Un epoch déjà admis peut drainer pendant Closing ; toute nouvelle admission est refusée. La représentation ControlProtocol1–14 reste descriptive, sans capacité de démarrage ni activation. La synchronisation du JSON conserve les contraintes de namespace/protocole aux formats3–14, même inactifs, et1/2 restent inactifs/sans protocole. [Preuves et limites](evidence/2026-11-12/human-scoped-ports/README.md).

Aucun service, rôle, stockage ou contrat d’autorité public nouveau. Les callers et mutateurs RAM/OIDC/offline doivent encore être raccordés ; l’attente sur Mutex Store n’est pas qualifiée courte par ces tests. La couverture privée11/12 est conservée lors de la promotion des deux chemins de contrat, sans transfert de qualification Full3.

## 10 novembre — format interne AuthV4 et migration explicite

La tranche retient le format4 du journal d'authentification SQLite existant
pour financer des parts finies tenant/unscoped en records et octets sous G.
Histoire L, tickets terminaux historiques R et marqueur réel M sont financés
avant les parts ; aucun emprunt ni recyclage implicite de l'historique commis.
Le propriétaire comptable n'accorde aucun droit métier. La garantie concerne
les memberships disjoints : un membre A+B peut consommer B.

Ce changement de format interne garde le contrôle Rust, les bases métier
séparées et les frontières/API existantes ; aucun nouveau service, moteur
de stockage ou credential. Le plan durable est immuable, config2/V4 explicite.
La migration3→4 requiert les consommateurs arrêtés, une sauvegarde V3 neuve,
les UUID/politique/histoire conservés et ajoute M aux compteurs/head ;
l'attestation CLI ne fence pas les processus. Aucun utilisateur réel n'est
migré par les essais de fixtures ; ni hot migration ni antirollback promis.
Setup1 reste V3/config1 ; SetupV2 est un autre lot, non livré par cette tranche.
[Preuves, compatibilité et limites](evidence/2026-11-10/authentication-tenant-capacity/README.md).
Les 28 résultats logiciels ont leurs deux sources explicites ; ils ne
qualifient ni disponibilité infinie, provider/SSO, runtime, reprise physique,
100 workers ou facturation. G09 FAIL, 0/12 gates globaux clos.

## 9 novembre 2026 — la délégation porte sur l'implémentation

Retour du mainteneur : le parallélisme doit faire avancer les gros chantiers d'implémentation, pas seulement les tests, revues et notes. Chaque chantier indépendant ouvert reçoit un propriétaire de développement, un périmètre et un livrable de code vérifiable. On nomme la dépendance qui empêche réellement de coder, on poursuit les autres chantiers et on réaffecte les agents disponibles sans attendre de relance (commit `696efd18`). Règle sans date dans `AGENTS.md`, §Méthode de travail.

## 8 novembre — propriété des connexions pour le lifecycle Gateway S2

Direction technique retenue par l'orchestrateur dans la frontière R3 déjà
autorisée : un helper Rust de bibliothèque possède les deux listeners et
leurs tâches de connexion, au lieu d'abandonner une future de serveur dont
les connexions resteraient hors de sa possession. Le handle de retrait est
acquis immédiatement après construction du GatewayState, avant les builders
fallibles, le signal et les binds. Retrait avant propagation d'erreur ou
annulation ; arrêt gracieux HTTP de cinq secondes conservé, puis abort/join
des connexions possédées et attente des vrais usages en cours jusqu'au commit.
Cette attente des usages ne devient pas une promesse d'arrêt total en cinq secondes.

Le helper expose directement `hyper-util =0.1.21`, déjà verrouillé et utilisé
par Axum, avec les features minimales `http1/server/service/tokio`. Aucun
nouveau service, moteur HTTP alternatif, version ou checksum n'est demandé.
Cette dépendance sert la possession et le test de fermeture des connexions,
notamment SSE. La résolution offline, les protocoles effectifs et les preuves
de fermeture/drainage restent à vérifier dans la composition réelle.

Les erreurs de pair restent locales à leur connexion ; les pannes internes
ne sont pas effacées pendant le drainage. La revue du candidat a relevé un
JoinError perdu après signal : le gel reste à corriger et tester. La fermeture
de source, ce choix et les tests préparés ne qualifient ni TLS, ni upgrades,
ni un lifecycle livré. Auth, Core, configuration et Main restent des tranches
à composer, vérifier et revoir ensemble avant intégration.

## 8 novembre — réservation Kubernetes V2 et migration 11 attribuées

Dans la direction des sessions V2 déjà autorisée par le mainteneur, Root valide
le contrat de réservation r3 après trois revues et traitement des défauts de
capacité, de récupération après décommission et de taille d'événement. Le choix
reste dans le gateway Rust, le rôle de contrôle Runner existant et les bases
SQLite séparées. Aucun nouveau service, rôle humain/worker ou transport n'est
créé. [Périmètre et invariants](KUBERNETES_ADMISSION.md#8-novembre--réservation-v2-et-récupération-avant-effet).

**La migration 10→11 est attribuée au lot de réservation des sessions Kubernetes
V2, sous coordination Root.** Le schéma 10 reste celui des permissions workers ;
ses marqueurs ne sont pas renommés. Aucun autre agent actif ne possède 11.
Les consommateurs, l'audit workload, son cache et les quotas historiques V1/V2
font partie du même lot. Ne pas réutiliser ce numéro pour le futur cutover du
transport exclusif.

Root accepte la route versionnée proposée
`POST /api/v1/kubernetes/session-reservations/{id}/control-recovery`, la politique
serveur par tenant `session_control_recovery_policy` et la couture opaque
d'authentification du contrat. La preuve vient de l'authentification Runner
réelle, réauthentifiée après queue ; ni TenantState, booléen, tenant libre, DTO
ou record relu ne la reconstruisent. Elle transmet au Store une autorité mémoire
bornée, liée au Store/namespace/requête et à son lease. Aucun header ou credential
n'est persisté. Retraite HTTP/TLS/erreurs et drainage sont obligatoires avant
activation de ce chemin.

L'acteur de récupération est `control_shared_runner`, distinct du créateur
broker historique, sans identité humaine déduite. Le budget workload reste
attribué au broker historique et au tenant. Une clôture ne porte que sur une
réservation dont aucun droit d'effet n'a jamais été émis. Aucun broker, grant,
worker ou autorité runtime n'est réactivé. Aucun repli de budget, d'audit ou de
confiance ; la saturation reste fail-closed et la capacité/rétention ouverte.

Le contrat privé r3 est conservé avec SHA-256
`7af2a8f7fa72ebcb4dea392fdf9b4a81bd4507546248235d06236e57e68472b8`
et sa revue indépendante. Les types, schémas et guides EN/FR distribués devront
rendre le contrat lisible sans ces pièces privées. Ce GO porte sur le code et
les tests locaux à préparer : route, schéma 11 et preuve ne sont pas encore
livrés. Migrations uniquement sur bases de test neuves, après gel et QA isolée.
Aucune migration de données existantes, action cluster, cloud ou PKI n'est
autorisée par cette décision ; aucun gate global n'est clos.

## 8 novembre — sessions Kubernetes V2 autorisées en code local

Le mainteneur approuve explicitement la [proposition du6novembre](KUBERNETES_ADMISSION.md)
relue au commit `f53b2f5` : code Rust et tests locaux des sessions V2, du canal
bootstrap, du stockage et du cycle de vie. L'accord conserve l'activation fermée
tant que les preuves d'identité, de stockage et d'isolation manquent. Aucun
lancement sur le cluster, suppression de données ou action cloud/PKI n'est inclus.

V1 reste lisible avec ses hashes et capacités fermés. V2 n'hérite d'aucun droit
d'exécution V1. Identité réelle du bootstrap, propriété/exclusivité/quiescence
du stockage, protection des sorties avant persistance runtime et échéance
durable restent des obligations à résoudre et qualifier ; un jeton lié au Pod,
un UID déclaré, un GET ou un DELETE réussi ne sont pas présentés comme ces preuves.
Les tranches de code et leurs tests ne constituent pas une session disponible.

## 8 novembre — index positif indépendant des verrous d'un tenant voisin

Choix d'implémentation du correctif K dans les frontières existantes : les
lookups voisins utilisent un snapshot déjà vérifié sans attendre une transaction
d'écriture, un mutex DB ou une lease. L'indisponibilité reste distincte de
l'absence. Un index positif partagé par origine conserve les collisions connues ;
il n'établit ni absence ni authentification et ne donne aucun droit d'exécution.

La dépendance Rust `arc-swap=1.9.4`, sans features par défaut, remplace le mutex
de ce cache pour permettre sa lecture même sous lease retenue. Elle est épinglée
avec checksum officiel et utilise `rustversion` déjà verrouillé ; aucun nouveau
service, stockage, schéma ou credential n'est introduit. Les données existantes
vérifiées sont publiées avant leurs marqueurs, les mutations uniquement après
COMMIT. Reprise, `integrity()` et abandon de transaction ont leurs régressions.
[Justification, revue, preuves et limites mémoire](evidence/2026-11-08/tenant-metadata-isolation/README.md).
Ce choix ne qualifie ni charge100, rétention, disponibilité physique ou release.

## 7 novembre — raccord privé du relais et cache de validation approuvés

Le mainteneur autorise la [direction relue du relais](RELAY_RUNTIME_HANDOFF.md)
au commit `c1748a2` : code Rust, configurations et tests logiciels locaux.
L'accord couvre le helper intra-worker, son socket privé, le flux exec dédié
vers l'instance exacte et les trois routes fermées. Il ne couvre pas une
campagne réelle du nouveau transport. Le protocole, l'accès HTTP, le journal
et le propriétaire runtime restent des acceptations distinctes ; aucune
qualification moteur ou disponibilité du parcours complet n'est déduite.

Le même échange autorise la préparation du cache public verrouillé manquant
pour le build frontend et le navigateur, et Clippy correspondant si absent.
Les versions, URL et empreintes sont celles du plan privé
`CACHE_PREPARATION.md` du 4 novembre. Vérifier les empreintes avant emploi ;
installation et exécution restent dans une QA isolée, sans réseau, sans secret
et sans appel modèle. Cet accord ne modifie ni dépendances ni lock et ne
permet pas une exécution native des builds/tests sur le poste.

## 7 novembre — canal de contrôle à capacité réservée approuvé

Le mainteneur approuve la [direction H](INGRESS_CONTROL_CAPACITY_PROPOSAL.md),
son code, ses configurations et ses tests locaux, sans action cloud. Le gateway
authentifie le contrôle avant corps et capacité ; le relais garde ses destinations
fixes et ne possède aucun credential propre. Les réseaux internes, l'ingestion
distincte, les permissions et les plans fermés sont préservés. Ce choix ne livre
pas encore le canal et ne ferme ni H, ni les écarts d'admission L ou de couplage K.

## 7 novembre — conserver les contrats fermés de l'export

Le compteur d'omissions ne s'ajoute ni à l'ACK IPC V1 ni au fait fermé
`broker.batch.export`. Un nouveau fait générique descriptif `workspace.export.policy`
le corrèle à la requête et au manifeste ; une absence historique reste inconnue.
La revue a fait reproduire le rejet d'un champ supplémentaire par l'ancien
décodeur avant restauration du contrat. Les modes ajoutés aux fingerprints sont
facultatifs à la lecture ; l'import projette uniquement l'observation vers la
couverture réellement enregistrée, sans changer les bytes/hashes historiques ni
affaiblir l'égalité générale. Le scan final conserve ses observations nouvelles.
[Sources et limites](evidence/2026-11-07/workspace-export/README.md).

## 6 novembre — reprise bornée de la seule déclaration de présence

Conserver l'acteur et son client/stream/binding/Pending, puis attendre sans
permit permet le retour après une panne temporaire sans accepter une rotation
ou créer une nouvelle séquence pour une opération incertaine. Après les trois
backoffs courts, une cadence `min(interval_seconds,30)` ne redémarre pas une
rafale avant ACK local. Droits, conflit, horloge, protocole, capacité et fichiers
privés conservent leurs refus terminaux. Les décisions d'exécution métier
gardent leur contrat. [Tests et portée](evidence/2026-11-06/presence-recovery/README.md).

## 6 novembre — snapshot CA explicite du CLI humain

Choix d'implémentation dans les frontières existantes : `--gateway-ca-file`
configure le seul trajet HTTPS CLI→gateway et remplace ses racines intégrées.
Charger une fois avant credentials/login, partager ce snapshot jusqu'au logout
et conserver la confiance IdP distincte évite une rotation implicite pendant
l'admission ou une reprise. Les octets du bundle rejoignent le binding export
avec un domaine versionné ; le digest par défaut ne change pas. Aucun schéma,
nouveau composant, PKI externe ou droit d'identité n'est ajouté.
[Implémentation, revue et preuves](evidence/2026-11-06/human-gateway-trust/README.md).
Une rotation approuvée demande un nouveau client/login explicite ; ce choix
n'apporte ni mTLS, installation système ni polling de révocation de certificat.

## 6 novembre — séparer avis de permission et activation Kubernetes

Le diagnostic historique reste GET-only ; les avis SelfSubjectAccessReview
exigent `doctor --check-permissions`. Douze actions internes fixent le scope,
sans URL/corps/identité fournis par l'appelant. Un avis allowed n'est ni une
capacité de session, ni une preuve de policy, CNI ou admission effective.
Les namespaces inconnus, supprimés ou non actifs interdisent préflight et
CREATE retenu ; aucun diagnostic ne répare le cluster ou régénère son identité.
Le budget opt-in est global30s, requête8s/connexion3s, réponse SSAR32Kio/profondeur16,
sans redirection, proxy ambiant ou retry. Motifs distants et secrets restent
hors rapport. Le profil de sessions V2 demeure une proposition distincte,
sans activation ni conversion des capacités historiques.

## 6 novembre — drainer les seules tâches d'audit acceptées

Le suivi des owners cold appartient au service existant, avec N slots physiques
liés à sa capacité configurée. La fermeture et leur enregistrement sont atomiques.
Le shutdown joint d'abord le producteur, puis tous les handles retenus, même
après erreur. Attendre tous les permis execution ferait attendre aussi Full
DeferredRun et changerait un autre contrat : ils restent indépendants.

Le registre conserve handles et premier échec pendant poll, cancellation de
l'observateur et reap. Un sémaphore d'observateur évite de remplacer leurs
wakers entre drains concurrents, sans bloquer les producteurs. Les erreurs
restent fermées et agrégées après joins ; aucun timeout global ne cache leur
abandon. PartialConfirmed signifie uniquement que tous les reçus obtenus ont
été ACKés : stopping continue d'empêcher le second POST. Le Job reste à
réconcilier. [Reproduction et validation](VALIDATION.md#6-novembre--drainage-des-propriétaires-daudit).

## 6 novembre — séparer livraison d'audit et admission métier

Une paire V4 déjà durable et terminale peut être livrée par le vrai writer Stops
pendant que la barrière de démarrage reste fermée. Le chemin garde l'identité
runner fraîche, le scope exact, le même client HTTP et le recoupement du Worker
terminal. Il n'ouvre aucun contexte métier et ne confère pas de capacité Full.
L'index et la préparation précèdent le Job et ses essais, pour ne pas consommer
leur capacité sur des historiques sans lot admissible.

Un propriétaire détaché conserve tous les guards et réserves avant HTTP. Le
budget45s est échantillonné avant l'identité ; aucun timeout global ne doit
détruire le premier reçu pendant l'envoi suivant. Une erreur ou un arrêt après
ce reçu conduit au submit synchrone du sous-ensemble obtenu. Zéro reçu ne publie
rien. La fin de l'observateur n'annule pas le propriétaire ; sa survie ne vaut
pas arrêt du runtime ou processus. Le drainage explicite reste le chantier
suivant, sans modification des gardiens/D5 ou délais métier dans ce lot.

NotQueued signifie qu'aucun code journal de ce lot n'a exécuté. En cas de mort
de l'acteur, aucun ACK n'est annoncé ; les IDs prédurables restent disponibles
pour reprise. Ajouter un slot mémoire sans récupération conserverait la lease
sans réparer cet état : aucun nouveau stockage n'est introduit. La quarantaine
après enqueue conserve son contrat existant. Changer un fichier local n'est
pas annoncé comme révocation atomique d'un credential encore valide au gateway.

Le parallélisme inclut les compilations et tests indépendants, conformément à
la consigne du mainteneur. Une limite d'espace ou mémoire constatée justifie
un environnement séparé, pas une sérialisation globale ou un délai métier relevé.
Sources et preuves sont conservées et les échecs infrastructure ne deviennent
ni PASS ni défaut produit. [Résultats et limites](VALIDATION.md#6-novembre--propriétaire-authentifié-et-boucle-audit-restreinte).

## 6 novembre — un lot d'ACK sur la capacité Stops existante

La préparation d'audit et sa complétion restent dans l'acteur, la queue et la
lease du profil. Une sœur interne de `StopWriterClient`, construite seulement
depuis Backend::Stops, évite toute conversion vers Full ou extension du Cancel.
La réserve logique compte tous les jobs et le ticket de queue est possédé avant
HTTP. Les données Worker et reçus restent distinctes de l'identité authentifiée.

q=1 engage un lot exact et un head cible avant l'effet. Après perte d'attente
ou résultat ambigu, aucun second publisher n'est lancé sous cette réserve.
Le même lot peut seulement confirmer les données durables ; un autre lot est
un conflit. L'acteur retient fortement l'input avant erreur, sans son propre
sender afin de pouvoir se fermer ; Cancel reste admis. Une procédure explicite
de recomptage/reprise de cette quarantaine reste à livrer.

Les vérifications de scope portent sur l'ensemble des IDs et sur chaque
historique contre ses floors, avec rejets/partiels et usage contrôlés. Le helper
de lecture est partagé avec prepare ; les données des voisins sont libérées
successivement. Cette composition interne ne change ni format, rôle, service
ou stockage et ne requiert aucune nouvelle infrastructure. Son
[périmètre vérifié](VALIDATION.md#6-novembre--ack-retenu-composé-au-writer-stops)
précède le futur propriétaire authentifié et le raccord ServiceCold ; aucun
test de ces primitives ne ferme les gates de reprise ou de runtime.

## 5 novembre — ACK HTTP privé et ownership du journal Kubernetes

Le raccord broker réutilise le gateway, la base par tenant et les six routes
existantes. Le client produit une capacité non sérialisable après réception
d'un201 exact, contrôles de scope/horloge et négociation identité/protocole
avant et après Claim. Cette capacité est distincte de FreshStore ; ni réponse
JSON,200replay ou lecture du journal ne fabrique cette dernière. Les deux
lectures détectent une divergence, sans révocation atomique distribuée après
la dernière réponse. Activation et session de production restent fermées.

La capacité filesystem et le journal sont possédés avant effet possible et
POST Result. Après Outcome/ACK/refus, dispatch du travail bloquant sans nouvelle
attente d'admission, puis jointure ; la closure conserve l'ownership si son
attente async est perdue. Aucun réseau dans la closure, aucun fichier SQLite
au broker, aucun credential Kubernetes au gateway. L'annulation de tâche
bloquante en file, l'arrêt du runtime/processus et la panne physique ne sont
pas qualifiés par le test de perte d'attente async. Le snapshot Result attendu
complet précède l'ACK local et tout handle. Reprise avec mêmes candidat et
identités uniquement, sans nouvelle émission ; premier refus conservé.

Les [bornes et états](KUBERNETES_ADMISSION.md#raccord-broker-http-et-journal-privé)
font partie de ce raccord local dans l'architecture autorisée ; aucun nouveau
service, stockage ou accès cluster. Les [preuves](VALIDATION.md) distinguent
les composants HTTP/SQLite/fichiers réels et le peer Kubernetes TLS déclaré.

## 5 novembre — décisions V2 et API centrale du CREATE retenu

La même base SQLite par tenant et le même gateway produisent deux scopes
distincts. Admission engage la politique serveur canonique courante et son
empreinte ; Reconcile engage la vraie réservation originale et son hash de
décision, avec un nouveau préfixe et l'identité courante. Retirer une politique,
baisser un quota ou réouvrir le Store inactif ne doit pas empêcher de tracer
un effet déjà possible ; cela ne redonne aucun droit d'allocation ou d'émission.
Une identité ou un grant révoqué, un broker ou une incarnation divergente restent
refusés. Le changement ne fournit aucune reprise froide entre incarnations.

Le scope est contrôlé avant tout lookup idempotent. Une décision Reconcile ne
peut donc pas récupérer un Claim mutateur, même déjà committé. Son lookup dédié
restitue le reçu et snapshot historiques exacts, toujours ObserveOnly. Sous9,
seule une V2 appropriée accède aux opérations ; les capacités V1 sont refusées
avant lookup. Les octets, champs, ordre de tuple et domaine V1 sont conservés.
V2 utilise son domaine distinct et engage son scope après les champs communs.
Le marqueur9 borne l'origine de décision ; un nouvel enregistrement V1 après
ce marqueur demeure interdit.

Les six routes HTTP v1 sont exclusivement broker. Le tenant vient de sa preuve
authentifiée, jamais d'un champ libre ; politique et quota viennent du serveur.
L'upload borné précède le segment Store, puis identité et grant sont revérifiés.
Les erreurs historiques sont opaques ; les conflits courants gardent leurs
codes précis. Les données exactes contenant un secret connu sont refusées,
sans remplacement de hash ou troncature de reçu. Un commit suivi d'un refus
de réponse reste potentiellement durable et exige la reprise avec les mêmes
identités et CAS.

La réponse HTTP ne transforme pas un DTO en capacité mémoire Store. Claim201
atteste seulement le premier commit exact et une fenêtre valide à la
préparation de réponse ; sa réception encore live est une obligation du futur
client broker. Client, Coordinator9, activation, workspace et session Kubernetes
restent ouverts. Aucun nouveau service, stockage, credential cluster au gateway
ou appel cluster n'est introduit. Voir [contrat](KUBERNETES_ADMISSION.md),
[API](../api.md#kubernetes-held-create-http-v1) et [preuves](VALIDATION.md).

## 5 novembre — frontière de format d'audit Kubernetes 8→9

État historique au gel `734c78d`, avant la tranche V2 décrite ci-dessus.

Le format9 conserve les tables/index du format8, son namespace, ses projections
et ses opérations V1 historiques. Une sauvegarde8 neuve, vérifiée et synchronisée
précède la transaction qui ajoute un marqueur ordinaire fermé et change la
version. Le marqueur lie séparément le vrai genesis8 et le head immédiatement
précédent ; il consomme capacité ordinaire et un floor temporel, sans réserve
d'identité/broker ni activation nouvelle. Une lease live existante est conservée
dans le même processus ; une réouverture reste inactive. Le timestamp observé
ne doit pas dépasser sa réception durable. Les quotas communs et l'exclusivité
des sessions continuent de compter les réservations Kubernetes en9.

Cette étape est une frontière de compatibilité, pas un producteur de décision.
La validation/reconstruction de l'historique accepte8et9 ; les mutations,
lookups et replays opérationnels Kubernetes restent strictement sur8 tant que
EvidenceV2 et son producteur ne sont pas raccordés. Aucun nouvel enregistrement
V1 après le marqueur9 n'est accepté. La reprise opérationnelle sous9, y compris
le retour d'un ancien reçu exact avec une décision actuelle, reste un écart
obligatoire. Aucun ACK live ou permis CREATE n'est déduit du format9.

L'ancien writer8 doit refuser9 avant mutation ; aucun downgrade par réécriture
de `user_version` n'est pris en charge. La [validation ciblée](VALIDATION.md)
distingue cette preuve de compatibilité, les canaris du protocole/CLI et la
qualification runtime toujours ouverte. Les versions propres des plans,
identités et reçus sont conservées ; aucun guard frontend n'est inventé.

## 5 novembre — politique Kubernetes centrale, sans autorité implicite

La politique `held_create_policy` est une configuration du tenant dans le
gateway existant. Aucun corps de requête ni label de worker ne la choisit.
Absence/null laisse l'admission fermée ; un objet présent invalide empêche le
chargement avant ouverture des bases. Version1, TTL1à300secondes et1à64tuples
distincts sont validés, avec taille canonique maximale16Kio. Chaque tuple lie
l'empreinte complète d'autorité, le nom ET digest exacts d'image immuable et
le profil `kubernetes_held_pod_v1`. Aucun joker ni normalisation de ces valeurs.

La copie canonique trie les tuples, jamais le fichier opérateur. Le hash
sépare son domaine, inclut un NUL et engage tout le document canonique,
y compris version et TTL. La même validation d'image que le préflight est
réutilisée ; le profil n'acquiert aucune permission par sa sérialisation.
Le builder refuse doublons et identités non enregistrées, et ne modifie pas
les anciens clones de l'état gateway. Cette tranche ne crée pas de producteur
d'autorisation, de rechargement dynamique ou d'activation de cluster.

La suite doit engager cette politique dans une décision durable distincte
de la réconciliation, avec une migration explicite du format d'audit. Le
retrait d'une politique ne doit pas empêcher de conserver un résultat déjà
inconnu, ni redonner une permission de création par un simple replay. Le
[contrat de raccord](KUBERNETES_ADMISSION.md) précise cette cible encore ouverte.
Mêmes services, mêmes frontières et SQLite par tenant ; aucun stockage ou
service supplémentaire n'est introduit.

## 5 novembre — motifs de refus établis et premier diagnostic durable

Direction technique du lot local, vérifiée sur17fonctions ciblées : les erreurs de CAS
d'un résultat doivent provenir du comparateur transactionnel après le hash
d'intention et le lien au claim exacts. L'epoch attendu inférieur établit
`StaleEpoch`, supérieur reste `Conflict` ; à epoch égal, la révision inférieure
établit `StaleRevision`, supérieure reste `Conflict`. Les autres conflits
restent génériques. Le replay d'une opération
déjà committée conserve son reçu historique avant cette comparaison.

Une erreur rencontrée en validant un historique n'est pas le refus de la
mutation courante. La frontière de validation Kubernetes doit la rendre
opaque/indisponible sans conserver une cause typed stale dans la chaîne
anyhow ; le Store reste invalidé. Le modèle de mutation courant conserve
ses erreurs précises après validation de la transaction. La reproduction
et la correction de cette séparation sont vérifiées dans le même lot local.

Le journal garde un seul premier motif historique et le candidat exact ;
la nouvelle variante `control_rejected` complète les motifs existants sans
inventer la cause d'un conflit. Un ACK ultérieur ne réécrit pas le diagnostic.
Le lecteur antérieur refuse ce nouveau code fermé ; aucune compatibilité
descendante ni migration automatique n'est annoncée. La forme des anciens
codes, fichiers, candidats et ACK reste conservée. Ni stockage, service,
permission de production ou opération cluster supplémentaire n'est ajouté.

## 5 novembre — une seule reprise du résultat de CREATE retenu

Le coordinateur Rust interne compose les capacités Store, identité broker,
autorisation exacte, runtime et journal existants ; il n'ajoute ni service,
point d'entrée ni constructeur d'autorité de production. Sa composition locale
est vérifiée par cinq parents ciblés. Tous les résultats, y compris incertains et
les refus avant envoi après claim confirmé, doivent suivre la même séquence :
candidat durable, confirmation centrale exacte, ACK local durable, puis
publication descriptive. Un retour incertain ne publie jamais de handle.

La reprise utilise exclusivement le candidat retenu avec ses identités et
CAS originaux. Elle ne réclame pas de nouveau claim et ne joint pas Kubernetes,
même sous contrôle rouvert inactif. Un refus central générique reste opaque ;
aucune classification stale ni révision de rattrapage n'est inventée. Si la
réponse n'a pas été retenue avant un crash, la reprise conserve une inconnue
et interdit la réémission. Il n'y a aucun await entre retour runtime et
rétention du candidat ; cela ne prétend pas rendre atomiques réseau et disque.

Le raccord opérationnel broker/contrôle reste à résoudre : le service broker
actuel emploie HTTP, alors que la capacité fraîche actuelle est produite dans
le processus Store. Un DTO reçu par HTTP ne fabrique pas cette permission.
Cette composition locale ne qualifie pas ce raccord et ne déplace pas les
credentials Kubernetes dans le gateway pour le contourner.
Les opérations Store et journal restent synchrones dans cette composition.
L'isolation de leurs I/O sur un propriétaire de contrôle borné doit être
résolue au raccord d'exploitation ; ce lot ne prouve pas qu'elles épargnent
les threads Tokio partagés.
Le code durable de refus manquait à ce premier gel ; il est désormais raccordé
par la tranche décrite ci-dessus. Le raccord d'exploitation reste distinct.

## 5 novembre — décision exacte et journal du CREATE retenu

La fondation locale du [contrat approuvé](KUBERNETES_ADMISSION.md) conserve une
seule base tenant et ajoute une table de projection sous schema8. Le quota
additionne les réservations de workers et de CREATE dans la même transaction.
Une migration sauvegardée ne restaure aucune supervision après réouverture.

La capacité exacte reste opaque et sans constructeur en production. L'audit
conserve une décision descriptive `control_decision`, liée au tenant retenu,
broker/incarnation/credential et révisions, intention, empreinte d'autorité
complète, quota, expiration et head d'origine. Ce nom évite de prendre une
décision sans secret pour un champ Bearer `authorization` ; le redacteur et
le refus de toute transformation restent inchangés. Le replay vérifie les
identités historiques à l'origine puis à la mutation, et leurs deux bornes
d'expiration. Le reçu historique n'est jamais une identité actuelle.

Seul le retour complet du premier commit peut produire une preuve fraîche,
dans la fenêtre originale ; tout replay et toute publication périmée rendent
`ObserveOnly`. Le journal distinct garde sept fichiers append-only bornés,
avec contrôle des capacités, sync fichier/répertoire et revalidation avant
succès. Les protections sont plafonnées après déduplication, sans augmenter
les limites. Les fichiers partiels restent des erreurs conservées. Une reprise
ou rétention de claim historique ferme irréversiblement l'émission locale ;
un accusé exact du résultat et sa rétention durable sont nécessaires avant
le handle d'inspection. Aucun start/release, adoption ou nettoyage automatique
ne découle de ce handle. Transport et permission consommable sont ensuite
reliés sur une fixture TLS locale ; leur activation en production reste fermée.

Le point préclaim retient le même producteur HostClock jusqu'au dernier guard,
sans renouveler le budget après l'ACK ou les syncs. Les reprises choisissent
une lecture centrale sans création plutôt que le claim mutateur. Le guard
concret est consommé après acquisition transport, construction de requête et
revalidations FS ; seul un POST collection fixe peut suivre, sans await
intermédiaire.201 seul confirme localement le résultat ;200/202 restent des
inconnues conservatrices, même si l'API Kubernetes les documente comme succès.
La vérification NamespaceUID avant/après réduit les divergences observables,
sans prétendre être atomique avec CREATE. Aucun booléen ou trait de guard
public ne remplace la permission opaque ni les gates d'activation.

## 4 novembre — création Kubernetes retenue, direction locale approuvée

La [proposition relue](KUBERNETES_ADMISSION.md) sépare une création de Pod
avec gate imposée de toute libération pour exécution. Elle vise à retenir
UID/spec avant un futur start, sans présenter cette préparation comme un
adaptateur livré. L'accord demandé porte sur conception, code et tests
locaux ; aucun effet cluster ni release n'est autorisé par le document.

Le mainteneur autorise explicitement cette direction et le code local.
Permission centrale exacte et garantie NamespaceUID/admission restent à
définir et prouver avant effet réel. Nom/labels et GET après CREATE ne
remplacent pas l'ownership ou une barrière avant effet. Aucun start/release
ni action cluster n'est autorisé ; contrats Docker/Podman et gates inchangés.

## 4 novembre — provisionner les grants broker par le CLI existant

Les actions fermées `broker_grant` et `broker_revoke` rejoignent les manifestes
de `workload prepare/apply/resume/status`. Les commandes, routes v1, rôle runner
et stockage tenant restent les mêmes ; aucune nouvelle identité, permission
serveur, migration ou découverte automatique n'est ajoutée. La préparation
fige uniquement un UUID d'opération et les choix explicites de l'opérateur,
sans émettre de clé ni changer d'incarnation. Les anciens documents privés
V1 de bindings et reçus conservent leur forme sérialisée.

Les engagements d'entrée réutilisent le `Change` privé exact du Store grâce à
deux fonctions pures, sans recopier son format de hash dans le CLI. Le reçu
historique et son résultat sont validés avant persistance ; ils ne constituent
ni une identité portable ni une preuve de disponibilité courante. Une
révocation du grant ne prouve pas l'arrêt d'un worker et ne libère pas sa
quota. [Guide EN](../setup/workloads/README.md#prepare-a-broker-grant-or-revocation-from-the-cli)
et [FR](../setup/workloads/README.fr.md#préparer-un-grant-ou-une-révocation-de-broker-par-cli).

## 4 novembre — snapshot préparatoire sans scan redondant

Après comptage réel et RED du getter, `cached_head()` remplace la lecture
qui resynchronisait tout l'historique avant le premier GET. Il conserve
root/lock/anchor, mutex empoisonné et clone du Head ; ce snapshot n'est ni
une autorité ni une preuve de l'histoire actuelle. Les GET identity/self
restent frais ; append/préPOST/ACK/reopen gardent scans, secrets, capacité,
réserve du reçu, identités et resynchronisations. Un historique altéré peut
donc être découvert après un GET, mais jamais après un POST rendu possible
par ce seul cache. Aucun format, rôle, endpoint ou limite modifié.

Le scope de mesure test concerne les syncs demandés par un répertoire,
y compris ses ancêtres extérieurs au scope physique. Les wrappers ajoutés
exécutent les mêmes syscalls, une fois, et l'expansion non-test reste le
corps original. Un seul collecteur, explicitement sérialisé entre tests.
Les trois scans restants et le clone O(N) ne qualifient pas une grande
rétention ; les durées sur tmpfs ne qualifient pas le disque de l'opérateur.
[Avant/après et refus conservés](VALIDATION.md#4-novembre--compteurs-de-durabilité-et-snapshot-du-publisher).

## 4 novembre — publication possédée par le service broker

Raccord dans le processus Rust et les trois API Broker existants, sans
service, rôle, stockage serveur ou frontière nouvelle. `presence_file`
est facultatif dans les profils Registry wire2 ; wire1 et les profils
sans activation gardent leur comportement. Le service possède les acteurs,
les signale et les rejoint avant de libérer sa lease. Recovery-only n'ouvre
pas les fichiers de présence et ne lance pas ce raccord.

Le chargement privé reste en lecture seule jusqu'au préflight cumulatif des
fichiers/secrets de tous les profils. Pending synchronisé et reçu immuable
encadrent le POST exact. Le hash réutilise la sérialisation historique du
Store, sans reconstruire une preuve de travail courante depuis des données
locales. Une nouvelle incarnation ne réinitialise pas la révision heartbeat
globale du serveur. Rotation de binding avec pending non résolu, histoire
manquante/substituée et divergence de contenu exigent une réconciliation.

Une panne de publication réseau/auth/budget/flux laisse sa présence périmer
sans tuer un job ou modifier STOP/quota. Une configuration ou exclusion
de contrôle devenue dangereuse ferme l'admission métier. Les réponses
HTTP non200 restent des catégories opaques sans prose distante persistée ;
les enveloppes200 sont contrôlées avant décodage strict. Le retry transport
est borné à trois reprises, avec backoff100/250/500ms ; un429 n'est pas
rejoué périodiquement. Les limites d'audit sont cumulées par broker, même
après rotation ou changement d'incarnation.

Au gel initial du publisher, l'historique est relu/synchronisé quatre fois par cycle réussi ; coût et
rétention soutenue restent à mesurer, sans promesse de présence indéfinie
ni procédure de purge qualifiée. Les guides [EN](../setup/broker/PRESENCE.md)
et [FR](../setup/broker/PRESENCE.fr.md) distinguent ces limites de la reprise
runtime, du relais et de la fédération complète. Les résultats exécutés
sont consignés séparément dans [VALIDATION](VALIDATION.md).

## 4 novembre — projection de portée depuis la preuve Broker

Raccord additif dans le gateway existant : `GET /api/v1/brokers/identity`
utilise `VerifiedBroker`, sans service, rôle, stockage ou migration nouvelle.
Une lecture runner réussie et les métadonnées `/brokers/self` ne suffisent
pas à associer une autre clé Broker au même tenant/namespace. Le DTO fermé
est distinct de l'autorité interne non désérialisable ; une transaction
checked revalide binding, grant, horloge et périmètre avant de produire ses
neuf champs. Une lease de présence stale n'est pas une révocation du grant.

La même preuve fournit le Redactor de sortie. Si un champ contient une clé
retenue, toute l'enveloppe est refusée en503 opaque, sans inventer d'ID
masqué. La garde concerne cette nouvelle route ; les réponses historiques
self/heartbeat et leurs collisions manuelles restent un écart distinct.
Cette observation ne renouvelle aucune lease et ne fournit ni santé runtime
ni autorité durable pour un futur POST. L'émission de présence par `serve`
et sa reprise exigent leur propre lot ; le replay existant dépend aussi des
révisions binding/grant et ne peut être reconstruit par ce seul GET.

En parallèle, les profils Kubernetes locaux séparent lecture et Pod-create.
Ils provisionnent une identité de test dans un Namespace dédié, pas un
runtime. Le droit de création peut aussi consommer des objets du Namespace
selon son admission ; aucun isolement tenant ou réseau n'en est déduit.

## 4 novembre — provisionnement des identités techniques par CLI

Choix d'implémentation dans les frontières existantes, relu avant code :
client Rust dédié aux deux routes HTTP workload présentes, plutôt qu'écriture
SQLite hors ligne ou client POST arbitraire. Aucun nouveau service, rôle,
endpoint, stockage ou autorité de provisioning. Le tenant reste dérivé du
runner authentifié. Un RED ciblé précède le code applicatif.

`workload prepare` fixe localement origine, namespace et tenant attendus
comme gardes d'égalité, génère une fois les identités/credentials nécessaires,
puis synchronise secret privé et requête exacte dans une destination neuve.
Aucun HTTP à cette étape. `apply`/`resume` authentifient le runner courant
explicitement fourni, comparent le protocole serveur et publient durablement
le scope avant un POST unique. Aucun retry transparent, CAS deviné,
changement d'expiry ou régénération en reprise ; un nouveau credential
runner peut reprendre la même opération dans le même scope. `status` lit
seulement la préparation locale validée. Fichiers/parents retenus par FD,
verrou exclusif, revalidation et reçu publié par directory privée staging
et publication exclusive ; les écritures partielles restent conservées.

Le manifeste fermé porte issue/rotate/revoke et CAS explicite ; ni tenant
mutateur, actor, secret brut, digest choisi ou route libre. Input privé ou
stdin borné16Kio/5s. HTTPS vérifié ou HTTP sur IP loopback numérique,
sans proxy/redirection/retry. AC explicite facultative certificate-only
64Kio/8certificats via le parseur existant, remplaçant les racines intégrées,
sans désactiver chaîne/nom ; les fichiers courants sont revalidés par requête.

Un reçu prouve une mutation historique durable, même rejouée après rotation,
révocation ou expiration. Le résultat reste `operation_recorded` avec état
courant `not_observed`, sans promettre clé active, remise au worker, lancement
ou arrêt. Le client compare credential/révision/audit et le contexte de la
requête ; le reçu n'a pas de liaison cryptographique operation/sujet/tenant.
Le préflight GET puis POST n'est pas une CAS serveur contre reconfiguration
concurrente du contrôle de confiance. Aucun de ces faits ne qualifie encore
transport worker, fédération, reprise runtime ou release production.

## 4 novembre — accusé OIDC lié à chaque client et opération

Conserver le gateway comme propriétaire de l'admission Web et la CLI comme
propriétaire de son échange fournisseur natif. Ajouter uniquement deux URI
de retour statiques HTTPS facultatives, Web/CLI, dans le contrat existant.
Ce sont des valeurs d'accusé comparées exactement ; aucun service ni
callback supplémentaire, listener TLS, changement DNS ou accès à ces URI
n'est nécessaire. La corrélation fraîche reste privée à chaque opération.
Une erreur refuse l'accusé, sans retry ou repli vers le protocole historique.
L'absence des options conserve ce protocole et la sérialisation existante.

Le profil supporté exige302/303, Location unique exact et corps vide ; ce
choix produit n'est pas présenté comme une règle universelle OIDC. Les
profils Keycloak fournissent les registrations explicites correspondantes,
distinctes des callbacks de login. Un realm existant se met à jour sans
réimportation destructive, en conservant utilisateurs, identités, données,
audit et registrations encore utilisées. Les deux versions gateway/CLI
doivent accepter les nouveaux champs avant activation. Aucun accusé ne
vaut révocation globale des JWT ou preuve de visite du retour.
[Preuves et limites](VALIDATION.md#4-novembre--accusé-de-déconnexion-oidc-et-profils-explicites).

## 4 novembre — inventaire de récupération sans admission implicite

Retenir la queue STOP, son reader et ses planchers pour découvrir les UUID
acceptés ; ne pas charger les blobs métier pour cette consultation. Une
erreur commune d'ancre/lease refuse toute projection. Une erreur locale
conserve seulement les autres faits prouvés, avec couverture partielle et
sans inventer de total ou de continuation.

Sur profil froid, un service normal refuse avant la factory : une lecture
ne doit ni amorcer Full ni mettre tout le service en maintenance. Le mode
récupération explicitement lancé peut ouvrir Stops par la factory existante ;
une cellule Full/Stops retenue est réutilisée sans promotion. Le bootstrap
historique de RecoveryStatus reste inchangé. Aucun nouveau service, canal
FS, lease ou changement de frontière n'est introduit.

Un permis d'inventaire est porté par la commande jusqu'à sa fin, y compris
si son demandeur expire. Il empêche l'empilement de scans devant Cancel,
sans promettre préemption, place réservée ou latence. D5, reprise runtime
et retrait sûr des gardiens restent distincts. [Preuves](VALIDATION.md#4-novembre--inventaire-stop-du-broker).

## 4 novembre — revalidation SQLite, mesurer avant optimisation

L'analyse source WSI-Q02 confirme des traversées complètes après un commit
d'une autre connexion et dans le chemin de supervision ; les seules mesures
des SQL indexés ou du cache de capacité ne les comptent pas. Aucun coût global
borné, gain de latence ou capacité100 n'est déduit des résultats du registre.
La mesure suivante doit séparer chaîne, projections, supervision et capacité
à N/2N, avec un canari d'altération externe interposée après un commit connu.
Les délais du Mac sous pression ne constituent pas cet oracle.

Conserver la validation requise. Une égalité du head ou une génération
partagée ne suffit pas à exclure un writer externe ayant modifié une ancienne
projection. SQLite définit `data_version` comme une propriété locale à la
connexion ; ses valeurs ne se comparent qu'au sein de cette connexion.
`total_changes` ne compte pas les écritures des autres connexions.
[PRAGMA officiel](https://www.sqlite.org/pragma.html#pragma_data_version),
[compteur officiel](https://www.sqlite.org/c3ref/total_changes.html).
Aucun compteur de commits authentifiés n'est inféré de ces valeurs.

Pas de cache partagé supplémentaire ni de changement de persistance à ce
stade. Une future optimisation exige preuve d'invalidation, snapshot exact,
rollback et débits conservés ; la cible de capacité demeure obligatoire.
Diagnostic privé du4novembre SHA
`df3ae0b0c891e39e9433d4c8c04256fe4b545c2c7ba14812f8d396ea87d4cb60`.
WSI-Q02 reste ouvert ; aucun changement produit ou mesure exécutée par ce
diagnostic.

## 4 novembre — contrat de lecture humaine du registre brokers

Contrat technique de lot retenu après revue indépendante, **à implémenter**
après intégration du correctif proxy/F1 séparé. Il conserve gateway Rust,
identités existantes, SQLite par tenant et dashboard TypeScript ; aucun
service, accès moteur ou mécanisme de fédération n'est ajouté.

La nouvelle capacité administrative explicite `read_broker_registry` porte
sur les métadonnées d'infrastructure du tenant authentifié. Elle n'est pas
accordée automatiquement aux comptes, grants ou mappings OIDC existants.
`ReadTenantMetadata` conserve ses filtres d'organisation historiques.
Seul le contrôle authentifié/hors ligne peut accorder ou réactiver le nouveau
droit ; un administrateur d'organisation peut le conserver dormant ou le
retirer sous ses anciens droits, jamais l'ajouter/réactiver. Principal et
organisation du membership restent immuables. OIDC exige à la fois grant
local explicite et plafond configuré ; aucun rôle IdP seul ne suffit.

L'audit de lecture brokers possède un nouveau type/kind versionné, sans
élargir le V1 historique des lectures de ressources. Migration6→7 explicite
sauvegardée, atomique et sans activation ; mêmes tables/index, nouveau
marqueur de capacité hash-linked. Pas de signature externe déduite. Lecture,
autorisation, projection bornée et reçu durable partagent une transaction,
avec les mêmes budgets humains F1 et une nouvelle réauthentification avant
publication. Les lecteurs/protocoles7 sont mis à jour ensemble ; les anciens
formats et leurs refus restent vérifiés.

Le DTO humain exclut credentials, digests et grants bruts. Sa pagination
broker distincte réutilise l'AEAD et l'unique compteur de nonce contextuel,
sans détourner un curseur de ressources. Le registre reste une lecture live,
pas un inventaire runtime complet. Un contexte ne possédant que ce droit
ouvre Brokers sans lecture automatique de ressources, événements, export
ou SSE, ni attribution implicite de ReadMetadata. Les refus F1 durables
arrêtent les lectures automatiques ; navigation ou visibilité ne réarment
pas ce refus. Perte de droits/contextes : abort et purge des données.

Gel privé du contrat révisé : SHA
`a97f70c5d29b515b0be5ffc268a463e2942c074880f530085a45df002569e28d` ;
revue de conception finale SHA
`3b462025da139b175fbe3954705633d4f3fb323202850fec3924b5e1a94ae968`.
À cette conception, ses tests restaient NOT_RUN. Depuis, les gels source
Rust/frontend ont les résultats ciblés consignés dans
[VALIDATION](VALIDATION.md#4-novembre--vue-humaine-des-brokers-gels-en-cours).
La composition9ee05cc n'a reçu qu'une comparaison des54hashes, pas un rejeu.
Build/navigateur/Clippy restent ouverts ; le registre humain seul ne qualifie
ni travailleurs, ni fédération, ni release.

## 4 novembre — proposition de transport des workers sans réseau, décision attendue

**Proposition uniquement : aucun accord, code ou test runtime de ce canal.**
Le backend du relais est intégré, mais un worker `network:none` ne peut pas
joindre son API. Le mainteneur doit décider de l'exception au contrat actuel
« aucun nouveau socket ou secret au worker ». Le socket proposé reste interne
au tmpfs du worker ; aucun secret de contrôle n'y est remis.

Direction proposée : employer `exec -i` sans TTY dans le CID exact, via
l'invocation moteur approuvée existante. Un adaptateur Rust non fiable dans
l'image expose son socket local et parle HTTP/1.1 sur les pipes ; un pont Rust
du broker reconstruit uniquement send/inbox/ACK vers le relais. La preuve
workload de la tentative reste en mémoire du broker, jamais dans le worker,
son environnement, argv, logs ou messages. Aucun nouveau daemon de confiance,
réseau, montage hôte, socket moteur ou accès runner/SSO n'est proposé.

Les alternatives ont été examinées : un UDS hôte ne traverse pas de façon
établie les noyaux macOS/VM ; un UDS en volume VM nécessiterait un compagnon
de confiance et des montages supplémentaires. L'exec évite ces deux ajouts,
mais ses propriétés duplex, EOF et terminaison restent à vérifier sur chaque
moteur réel. L'échec de ces probes demande une nouvelle décision, sans repli
réseau implicite.

L'accord de direction porterait sur les livrables obligatoires suivants :

- Nouveau preset/version d'empreinte et checkpoint, sans modifier le sens
  des profils historiques. Wrapper Rust en attente, image et environnement
  fermés, aucun contenu du workspace exécuté avant la libération.
- Ordre durable : start du bootstrap inspecté → canal prêt → Running central
  acquitté et reçu conservé → marqueur irréversible de libération → unique
  réponse autorisant le programme. Une réponse perdue ou partielle est
  ambiguë : aucune réémission ni nouveau start, arrêt/réconciliation du même
  CID et quota conservée tant qu'une observation terminale admissible manque.
- Une époque de transport propriétaire, CAS et identité CID/StartedAt/
  RestartCount ; stop et échéance originale gardent priorité. Rotation sous
  le même credential_id et tentative, sans renouveler budgets ou idempotence.
  L'exclusivité centrale du binding reste un contrat à définir et vérifier
  atomiquement avant activation, avec migration explicite si nécessaire.
  Le schéma6 actuel ne prouve pas cette exclusivité.
- Un seul parseur HTTP standard, DTO fermés, chemins fixes, requêtes amont
  reconstruites. Normalisation de Content-Length de même valeur numérique
  admise ; valeurs divergentes, Transfer-Encoding et CL+TE refusés. Aucun
  forwarding de Host/Authorization/URL ni proxy générique. Limites de corps,
  en-têtes, concurrence, débit et temps vérifiées avant disponibilité.
- EOF ou sortie du client moteur ne prouvent pas la fin de l'exec distant.
  Aucune reconnexion/adoption sans preuve de terminaison ; aucune répétition
  de libération. Ni fencing distribué ni reprise D5 ne sont déduits de ce lot.
- RED/GREEN ciblés et revue indépendante des transitions, framing et preuves,
  puis probes Docker/Podman distincts et recette réelle A1/A2/B1 : échange
  autorisé, refus inter-tenant, révocation, panne/reprise, audit et quotas.

La proposition détaillée et ses revues privées du4novembre restent des
preuves de conception, pas des garanties runtime. Cette direction n'autorise
aucune installation OS, action cloud/PKI, modification de D5 ou relèvement de
deadline. Jusqu'à décision et satisfaction des prérequis, le lancement avec
ce nouveau canal reste indisponible. Le diagnostic CLI Kubernetes en lecture
seule avance indépendamment, sans admission de pod.

### Précisions de conception après lecture du code courant

Revue du 4 novembre sur `f7129cf` : plusieurs `credential_id` peuvent désigner
le même sujet worker. Le schéma actuel ne fournit pas d'époque exclusive de
transport. Avant activation, définir un propriétaire canonique par
`worker_id + attempt_id + generation`, lié à son credential, son époque et
sa révision, dans la même base tenant. Acquisition, CAS, révocation et audit
doivent être transactionnels, avec migration explicite si nécessaire.
Une nouvelle époque ne devient pas une nouvelle génération centrale : le
contrat actuel accepte seulement `generation: 1`. Toute autorisation
ultérieure doit vérifier ce propriétaire courant ; créer un registre sans
invalider les anciennes preuves ne suffit pas. Rotation sous le même
`credential_id` pour préserver identité, budgets et idempotence. Aucun
transfert ou réattachement tant que la quiescence de l'ancien exec est
inconnue, même si un bail ou un client local a expiré.

Le bootstrap d'une image quelconque ne prouve pas l'absence d'exécution
métier antérieure. Le nouveau preset doit fixer le processus effectif,
l'ENTRYPOINT, l'artefact wrapper vérifié et ses permissions ainsi que les
droits du workspace. Un `Ready` émis par un adaptateur non fiable n'est pas
une preuve indépendante de cette retenue. Les profils historiques ne
changent pas de sens ; aucun wrapper ou changement d'empreinte n'est livré
par cette proposition.

Les mutations relayées exigent une préparation privée bornée distincte de
l'outbox d'événements : identité d'opération et requête exacte retenues avant
POST, réponse/reçu validés, reprise exacte sous autorité fraîche. Les corps
éventuellement nécessaires au rejeu restent des données métier privées ;
l'audit conserve leurs métadonnées et hashes. Aucun ACK applicatif implicite
après simple livraison, polling illimité ou nouvel UUID pour contourner un
refus. Le contrôle doit être réellement actif et le worker Running avec
quota et inspection cohérents ; aucun faux état ou contournement de la
réactivation froide n'alimente cette verticale.

### Coordination proposée le 6 novembre avec les sessions Kubernetes V2

Le canal applicatif Rust broker↔worker doit être commun aux deux transports,
avec un seul framing fermé, ses DTO versionnés et ses bornes de corps,
en-têtes, concurrence, débit et temps. Les consommateurs sont le bootstrap
Rust retenu, le pont du broker et les opérations existantes du relais
send/inbox/ACK ; le handoff de session ne crée pas un second bootstrap ou un
proxy libre. Les messages Ready, release et résultat déclaré restent distincts
des opérations du relais et des observations indépendantes du runtime. Les
identifiants présents dans une trame servent à la corrélation : ils ne créent
ni identité, tenant, permission ni preuve d'exécution. Le format exact et les
limites communes doivent être figés ensemble avant leur implémentation.

La [proposition de sessions Kubernetes V2](https://github.com/Needdoliprane/ai-guard/blob/4856db693c1012775fb25d26f5ab9c905c0d856f/docs/engineering/KUBERNETES_ADMISSION.md#proposition-du-6-novembre--sessions-exécutables-et-canal-worker)
porte le même canal applicatif sur un attach sans TTY. Les enveloppes de
transport restent spécifiques : exec-i dans le CID exact avec StartedAt et
RestartCount retenus pour Docker/Podman ; protocole remotecommand et PodUID
retenu pour Kubernetes. Une trame Ready ou la fermeture du transport ne
remplace aucune vérification indépendante de l'identité, du confinement ou de
la quiescence. Les credentials de contrôle restent au broker, sans secret
runner/SSO ou réseau général remis au worker.

Le propriétaire exclusif central décrit ci-dessus et la migration explicite
doivent être communs aux consommateurs send/inbox/ACK et session. Les anciens
bindings non exclusifs ne conservent aucun chemin d'autorisation concurrent
du nouveau canal. Les profils et traces historiques restent lisibles, sans
conversion en capacité de session V2, sans réactivation implicite et sans
renouvellement des échéances. Cette coordination reste une proposition ; la
projection workers↔brokers en lecture seule ne fournit ni transport runtime,
époque exclusive ni qualification multi-hôtes.

Un probe d'outils OS sur Docker Desktop 29.9.2 ARM64 a depuis confirmé une
copie stdin exacte de 27 octets, incluant NUL, et une sortie de 23 octets
avant EOF via `exec -i`, sans TTY distant. Le conteneur jetable n'a reçu ni
réseau, volume, socket ou credential. Il n'a exécuté aucun worker produit.
Ces résultats ne prouvent ni framing HTTP, exclusivité, handoff, libération
unique ou terminaison distante après interruption ; Podman reste NOT_RUN.
[Commandes, preuves et limites](VALIDATION.md#4-novembre--primitives-docker-du-futur-canal-de-relais).

**Décision demandée** : autoriser cette direction de canal `exec -i`, le
socket interne tmpfs et le nouveau preset/checkpoint, avec pont Rust dans
le broker et preuve Workload conservée au contrôle. L'accord concerne
conception détaillée, code et tests locaux ; aucune installation OS ni action
cloud/PKI. L'activation reste fermée jusqu'à revue et preuves des contrats
ci-dessus, puis qualification Docker/Podman et recette A1/A2/B1. À la date
de cette mise à jour, cet accord n'a pas été reçu et aucun code du canal
n'est implémenté.

## 4 novembre — identité workload et relais dans le Store existant

Le schéma6 conserve une base SQLite par tenant, un audit et les réserves F1.
Migration explicite5→6 avec sauvegarde neuve, sans autoactivation ni remise à
zéro des budgets. Les rôles worker/broker restent distincts des clés
runner/viewer et des identités humaines ; l'ownership historique des digests
empêche une collision de classe après rotation/révocation.

Les corps du relais sont des données métier ; l'audit conserve métadonnées,
taille et hash. La purge ne retire que le corps expiré, sans supprimer les
tombstones d'idempotence. Send/read/ACK/heartbeat consomment une classe
workload bornée par tenant et principal canonique, jamais la réserve de
contrôle de confiance. Les index limitent les lectures de corps retenus et
la fenêtre de débit ; cela ne corrige pas le coût historique WSI-Q02.

Un maximum temporel dérivé est conservé par préfixe d'audit. L'autorisation
utilise une preuve interne, pas le timestamp JSON d'un client ; l'append et
le commit revérifient leur heure réelle. La précision entre requêtes est
milliseconde, sans réécriture de received_at ni garantie d'horloge générale.
Un refus logique de temps ne devient ni boîte vide ni corruption fictive.

Ce lot n'ajoute aucun service, moteur ou stockage. Le transport physique
depuis un worker network:none, la fédération et l'UI humaine unifiée restent
des obligations ouvertes. Un nouveau canal/preset de lancement demande une
proposition motivée et une décision avant réalisation ; aucun repli réseau
ou changement de sens de FixedSandboxV2 n'est autorisé par ce backend.

## 3 novembre — autorité Kubernetes explicite avant admission

Le premier sous-lot Kubernetes utilise les dépendances HTTP/TLS existantes
et une autorité retenue par le contrôle : origine HTTPS, AC, UID du namespace
kube-system et UID du namespace tenant. Aucun kubeconfig/contexte/plugin ou
proxy ambiant, aucun secret dans les workers. L'identité du tenant reste
authentifiée par le contrôle ; ces ancres ne sont pas une preuve d'identité.

Diagnostic et observation sont séparés de l'admission : UID/spec différents,
404 et observations manquantes restent erreurs/inconnues. Les limites de
ressources décrites par l'API ne deviennent pas une mesure effective. Aucun
nouveau RuntimeKind ni lancement n'est ajouté. L'admission reste fermée tant
que confinement, workspace, streaming et supervision durable ne sont pas
implémentés et qualifiés. Cible locale Docker Desktop mono-nœud ; ne pas
installer un CNI ou modifier le cluster pour rendre un test vert.

## 3 novembre — corrections de l'audit et périmètre des preuves

- L'export publie des fichiers0644 et omet les noms sensibles connus et les
  métadonnées actives ciblées ; le scan conserve les observations brutes.
  Les entrées omises restent validées et bornées. L'avertissement générique
  doit pouvoir être écrit avant publication, sans exposer de noms ; ce stderr
  n'est pas un reçu de livraison au client. Aucun assainissement universel ni
  conservation implicite des bits exécutables.
- L'erreur du store authentifié reste fermée. Les erreurs voisines n'empêchent
  plus l'identité saine ; les collisions lisibles restent refusées, y compris
  après provisioning. Une base illisible ne prouve aucune absence de collision
  et n'authentifie pas ses credentials. `contexts_complete` rend la projection
  partielle explicite ; gateway, dashboard et clients stricts se mettent à jour
  ensemble. Aucun changement de stockage ou migration de données par ce lot.
- Upload et échange ingress ont des budgets distincts. Les limites16/64,
  256Kio,5s/2s sont celles du code actuel, pas de nouvelles options publiques.
  Le runner conserve son arrêt sur erreur de suivi. La proposition60s reste
  soumise séparément ; aucun test de ces budgets ne qualifie le confinement.
- L'initiation SSO initiale reste volatile, bornée et expirable jusqu'à une
  preuve d'access token vérifiée. L'intention est alors durable avant lecture
  du compte/memberships et admission. Cela remplace, pour le login initial,
  l'ACK durable avant échange décrit dans la note historique du2novembre ;
  le refresh authentifié conserve son intention durable et son fencing.
  Une erreur d'enregistrement de cette intention refuse avant lecture tenant ;
  une erreur ultérieure ne signifie pas qu'aucune lecture n'a été auditée.
  Le format et les historiques existants restent conservés ; ce correctif ne
  restaure pas un journal déjà plein et ne qualifie pas le TTL initial complet.

Ces choix restent dans l'architecture autorisée. Les preuves et limitations
sont liées aux gels et plateformes dans [AUDIT_FOLLOWUP.md](AUDIT_FOLLOWUP.md).

### Lot D — périmètre des permis de lecture, décision retenue

Ruling : distinguer les lectures de profils/pages et la résolution des
métadonnées d'identité, avec un plafond tenant pour chacune. La cible est
Read4 et Discovery4 par tenant, sous les bornes globales existantes ; le contrôle
runner conserve sa réserve. Read ne doit pas être présenté comme couvrant
toutes les transactions d'authentification. Un lease doit correspondre au
store réellement consulté ; une source connue distincte du contexte doit
être couverte, sans double acquisition si les deux sont identiques.
Après résolution de la source humaine, `authenticate_local_digest` relève
déjà de Read dans l'extracteur initial. Un runner résolu revalide son propre
store sous son lease Control existant, sans dépendance à Discovery ; cette
réserve doit rester effective même lorsque les métadonnées sont saturées.

La découverte doit pouvoir vérifier les collisions même si le budget des
pages d'un voisin est saturé. Une lecture de métadonnées non admissible reste
une indisponibilité explicite, jamais une absence de binding. Les collisions
lisibles restent refusées dynamiquement ; la politique B d'erreurs voisines
après authentification d'une source saine reste applicable. Si aucune source
ne peut être authentifiée, la requête reste refusée. Aucun index de démarrage
ne devient une autorité et aucun nouveau stockage/service n'est introduit.

Ce choix ajoute une réserve bornée de métadonnées au plafond de pages ; il ne
promet ni équité complète entre tenants ni disponibilité de la découverte
quand son propre budget est saturé. Les profils OIDC restent des lectures
Read, auditables et sujettes aux règles de couverture partielle. Les tests
doivent observer les transactions effectivement exécutées sous saturation,
pas seulement le statut HTTP final. Les trois reproductions ont atteint
leurs assertions de transactions hors permis sans oracle temporel, puis le
correctif a passé ses 59 fonctions ciblées, sa revue et le contrôle composé.
Cette décision est implémentée dans `b168784`, sans qualification globale
de disponibilité, de performance ou des runtimes.

## 2 novembre — navigation publique après le callback OIDC

Le retour réel Keycloak révèle callback303 puis complete403 : [Fetch Metadata tient compte de toute la chaîne de redirections](https://www.w3.org/TR/fetch-metadata/#redirects), même après retour à l'origine du dashboard. Le dashboard autorise donc la navigation GET exacte vers `/auth/oidc/complete` lorsque SSO est configuré, sans query et avec une seule valeur `navigate`/`document` pour chaque métadonnée correspondante. Son contenu reste le fichier statique public index.html, avec CSP, frame-ancestors/FrameDENY et no-store ; garder cette page sans données d'identité, de session ou de secret.

La remise des tokens reste un POST protégé par l'origine exacte, les métadonnées et le cookie corrélé ; callback, PKCE, nonce, consommation unique, droits et tenant restent sous l'autorité existante du gateway. Les méthodes/actions, API métier, fetch/subresources et configurations SSO désactivées conservent le refus cross-site. Ce correctif garde les frontières et routes approuvées. Régression RED observée,6tests/fmt/Clippy strict PASS et revue indépendante approuvée ; nouvelle image et recette réelle exigées avant qualification du trajet. [Preuves et état](VALIDATION.md#2-novembre--installation-conteneurisée-sso-neuve).

## 2 novembre — sessions OIDC durables et portée de l'audit

Choix d'implémentation de l'orchestrateur dans la frontière SSO approuvée : audit privé d'authentification distinct des bases métiers, empreintes de tokens séparées par domaine, générations positives sans wrap et transitions admission/refresh pending/rotation/fermeture atomiques avec leur audit. Une intention est consommable une seule fois ; son replay ne déclenche aucun nouvel échange fournisseur. Le CLI conserve son PKCE natif mais demande un ACK d'intention durable avant ses échanges : le gateway observe la demande et valide le token remis, sans prétendre avoir observé le nonce ou l'échange CLI. Aucun bearer, refresh token ou ID token brut n'est persisté.

Une lecture métier vérifie la session exacte active/non expirée et l'intégrité de l'audit d'authentification, puis persiste son reçu obligatoire dans le Store du tenant. Elle n'ajoute pas une écriture d'authentification redondante. La saturation du quota d'append d'authentification bloque les nouvelles mutations concernées, sans invalider à elle seule une session existante ; indisponibilité/intégrité invalide ou échec d'audit métier refusent la lecture. Logout efface toujours l'état mémoire local et distingue les résultats d'audit et d'IdP.

Après redémarrage, le registre mémoire vide n'admet ni anciennes sessions ni contextes implicitement ; les empreintes persistantes interdisent la réadmission du même access token déjà vu. Un rollback complet du journal à travers un redémarrage ne peut pas être détecté par ce seul journal : aucune garantie anti-rollback externe n'est annoncée. Restauration/reprise et véritable parcours IdP restent des qualifications ouvertes. Ces décisions décrivent le lot en cours, pas un SSO terminé.

## 1er novembre — propriété SSO approuvée par le mainteneur

Le mainteneur choisit explicitement le gateway Rust comme propriétaire des transactions PKCE et de la validation OIDC. Le dashboard relaie uniquement des routes d'authentification fixes ; seul le gateway rejoint le réseau interne Keycloak lorsque le profil de découverte est activé. Aucun nouveau service, secret client distribué, accès cloud ou changement DNS implicite n'est autorisé par cette décision. Elle remplace la proposition ancienne de propriété PKCE dans le dashboard, sans annoncer de connexion SSO livrée.

Le [contrat OIDC](SSO_OIDC.md#propriété-de-la-transaction) conserve clients publics Web/CLI distincts, stockage éphémère borné, protections du callback et audit obligatoire avant remise. Les durées, le renouvellement, la révocation et le stockage privé de l'audit de connexion doivent être figés avec l'implémentation ; aucune identité non rattachée ne choisit un tenant pour son audit. Le propriétaire et le raccord sont approuvés ; leurs effets restent NOT_RUN.

Le mainteneur demande aussi d'examiner le token exchange. La [RFC8693](https://www.rfc-editor.org/rfc/rfc8693.html) distingue sujet et acteur délégué ; elle n'accorde pas elle-même de permission métier. L'échange standard [Keycloak](https://www.keycloak.org/securing-apps/token-exchange) exige actuellement un client confidentiel demandeur, ne fournit pas une chaîne de révocation des access tokens et présente sa délégation comme preview. Il reste une option à évaluer pour les déploiements compatibles, sans dépendance obligatoire en local. Une session applicative opaque et une capacité d'exécution interne sont des contrats distincts d'un échange RFC8693. Aucun jeton humain ou credential runner ne rejoint un worker ; aucune de ces alternatives n'est déclarée implémentée par cette note.

## 1er novembre — diagnostic Jev compatible et masque effectif

Conserver le code d'erreur public et le downcast Rust existants ; transporter les observations dans un échec interne possédé par la requête, jamais dans un dernier résultat mutable partagé. L'API ajoute seulement un diagnostic fermé optionnel, limité à l'endpoint configuré. Aucune observation de relais ne devient une preuve du modèle ; corps et détails de transport restent exclus. La configuration décrit les paramètres fixes et le prompt réellement admis : un builder commun et un contrôle du masque sur toute la trame fixe avant POST refusent les collisions, sans retirer les masques utilisateur. Pas de nouvelle dépendance, migration, service, retry ou délai augmenté.

## 1er novembre — protocole durable des lectures humaines

Le vocabulaire `control.identity.access` reçoit un schéma5 explicite et le marqueur unique `control.identity.human_access.genesis`, lié au namespace, au genesis identité4 et à la tête précédente. Le SQL ne change pas ; les anciennes versions refusent5. Migration4→5 avec backup/head contrôlés, aucun downgrade ni démarrage automatique. Le défaut CLI de migration reste2 ; les opérations humaines offline conservent4 ou5 pour le vocabulaire de mutation inchangé, tandis que la lecture humaine auditée exige5.

Les credentials humains sont séparés de runner/viewer et des authentifications fournisseurs IA. Le provisioning prépare d'abord les fichiers privés/reçus, puis compte, binding et membership dans une transaction auditée idempotente. L'acteur de maintenance vient du filesystem/UID effectif ; un `actor` JSON est refusé. Permissions et tenant sont relus depuis l'identité authentifiée, sans conversion en clé de lecture tenant entier. OIDC/PKCE et délégation restent des contrats obligatoires distincts, sans prétendre à un SSO livré.

## 1er novembre — pagination humaine et version d'autorisation opaque

Le candidat de lecture humaine doit permettre les précédents et les retries pendant son contexte, sans exposer de compteur global. La revue a constaté que retirer les ancêtres de curseurs cassait la navigation après trois pages. Le contrat de ce lot non publié remplace ce cache de pages par des curseurs AEAD au sein d'un registre borné de contextes :4096 au total,64 par credential/principal, durée absolue300s, saturation explicite sans éviction vivante. Chaque contexte possède une clé CSPRNG et un compteur de nonce partagés uniques, sans wrap ni réinitialisation ; aucune position d'audit n'est publique. La dépendance directe prévue `ring = "=0.17.14"` est déjà transitive et verrouillée ; le wrapper reste à implémenter, tester et relire.

La révision globale d'autorisation reste privée ; les DTO portent une `authorization_version` opaque. Les lectures revalident les droits et enregistrent durablement leur propre reçu avant restitution. Rejouer un curseur ne prouve pas la réception des données. Le SSE reprend après la dernière trame complète validée, avec doublons possibles au retry ; il ne promet pas le même futur lot encore inconnu. Les budgets de traversée ne constituent pas un quota contre l'exfiltration. Cette décision précise un contrat en cours ; elle ne qualifie ni authentification humaine, ni SSO, ni cloud.

## 1er novembre — identité humaine indexée et version de stockage explicite

Choix d'implémentation de l'orchestrateur dans la base SQLite par tenant existante : domaine humain distinct de `runner`/`viewer`, permissions personnelles/administratives explicites et projections indexées, avec audit atomique. Le lot en cours prépare un schéma4 exact et une migration3→4 explicite avec sauvegarde vérifiée ; aucun objet ni nouveau domaine métier n'est dissimulé sous le schéma3. Les lecteurs de supervision ne reconnaissent4 qu'avec les capacités et invariants effectivement conservés ; ni comparaison `>=3` ni réactivation lors d'une ouverture/migration. Les formats des plans fournisseurs restent distincts et inchangés.

Un journal d'identité reconstruit à chaque accès a été écarté : son coût croîtrait avec l'historique et un plafond arbitraire pourrait bloquer des installations valides. Les scopes devront être revalidés à la lecture, y compris après révocation ; aucune ancienne session ou clé technique ne devient implicitement une identité humaine. Le registre broker aura ses propres bindings authentifiés, sa migration coordonnée et son producteur réel ; une identité moteur ne permet aucune attribution rétroactive. Ces décisions organisent les lots, sans livrer OIDC/PKCE, le lancement humain délégué ou la fédération par leur rédaction.

## 1er novembre — propriété native indépendante du listener

Le RED S0 montre qu'une lease locale au futur serveur peut être relâchée avant ses owners IPC/natifs. La même Arc/FD est désormais retenue par State/acteurs et un owner natif borné qui possède les handles. Progression Weak, garde de sortie et vrai join avant toute attente STOP ; fin idle/NotStarted connue, Cancel conservé. Les erreurs ou handles consommés par join échoué restent inconnus : lease et owners restants retenus jusqu'à fin du processus, sans nouvelle autorité, éviction ou preuve de retraite. Le support non mutatif est détaché à l'abandon, distinct des handles acteur/progression qu'il continue à posséder. [Sept fonctions ciblées, checks et limites](VALIDATION.md#1er-novembre--s0-r2-green-ciblé). Cette correction du même binaire ne modifie ni architecture réseau, protocole, ledger, deadline ou installation OS ; D5 demeure ouvert.

## 1er novembre — import TLS explicite vers des volumes de contrôle

Le démarrage réel refuse les projections dont le filesystem n'a pas de sémantique ACL qualifiée ; aucun élargissement de la politique commune n'est retenu. Le [contrat d'import TLS](TLS_MATERIAL_PROVISIONING.md) conserve validation hôte par FD, reader strict et contrôle Rust existant, avec paquet stdin fermé et préparateur ponctuel non privilégié vers deux volumes neufs. CA seule pour gateway, identité pour relais ; aucun secret au modèle/worker. Pas de nouveau service ou stockage métier, d'émission PKI, d'adoption/rotation ou d'activation implicite. Implémentation, tests ciblés et revues source sont depuis vérifiés ; la qualification runtime reste distincte et ouverte. Ce choix ne clôture G11 ni le parcours Jev intégré.

## 1er novembre — forme stricte des données historiques dans STOP3

Le nouveau transport3 conserve les schémas et comportements2. Ses records propres sont fermés, Option explicitement null/valeur. Les V1 embarquées suivent exactement leur sérialiseur historique : chaque membre émis est requis, null compris ; les cinq `skip_serializing_if` restent omis lorsqu'ils valent None. Cette exception résout la contradiction du premier contrat entre uniformité des Option et conservation exacte de RestoreV1. Le premier gel R4 qui injectait des nulls sur des champs omis n'a pas été exécuté ; il est conservé NOT_RUN, remplacé par R4b avant toute reproduction.

Le [contrat STOP3](BROKER_SUPERVISION.md#transport-stop3-complet--contrat-du-candidat-r4b-non-qualifié) exige refus récursif des clés dupliquées avant insertion en map, décodage typé depuis les octets originaux, témoin de forme comparé à Serialize(T), puis validateurs/MAC. Les nombres/lexèmes ne sont pas normalisés par une Value préalable. La feature `serde_json/raw_value` est autorisée seulement si nécessaire, sans nouveau paquet/version et avec lock à recouper. Cette décision ne valide pas le candidat, ses quatre écarts de revue, le ledger ou Full ; les tests restent des preuves à obtenir.

## 1er novembre — liaison TLS explicite du juge local

Le profil HTTP hôte reste disponible. Un profil TLS distinct réutilise le même modèle et le même relais Rust, dans deux réseaux internes : gateway↔relais sur judge_link, relais↔modèle sur inference. Aucun port modèle TLS publié, réseau de worker ajouté ou montage TLS sur le relais d'entrée du contrôle. Seule l'ancre publique atteint le gateway ; chaîne et clé leaf restent sur le relais modèle, clés privées d'AC chez l'opérateur. Le dernier saut HTTP interne n'est pas annoncé chiffré. Aucun DNS ou magasin de confiance OS n'est modifié.

La confiance Jev devient une configuration typée additive, conservant les anciennes API et la vérification chaîne/SAN/validité, sans proxy, redirect, retry ou repli permissif. Le lecteur de projections0444 root/euid est un port étroit distinct de PrivateFile0600, sans relâcher ses contrôles. Ce lot a un worktree dédié depuis58309ed ; implémentation, tests TLS négatifs, bornes/shutdown et revue restent à établir. Une connexion TLS ne qualifie ni le modèle à autoriser ni le cloud ; Allow local reste Review. Aucune nouvelle architecture métier n'est introduite.

## 1er novembre — compatibilité du futur protocole de retrait

R8 exige la forme exacte de Challenge/Auth/Grant/Status/Watch2, avec StopsOnly et Unverified(recovery_transport_only). Ajouter directement Verified, coverage ou Full à ces records fermés casserait le vrai client2. Root retient une négociation V3 authentifiée sur une connexion non encore accordée, après une préface2 inchangée, dans le même IPC et le même binaire. La solution alternative de versions appariées est plus simple mais ne fournit pas cette continuité. Aucun second listener ni migration implicite n'est ajouté.

Le [contrat de supervision](BROKER_SUPERVISION.md) fixe le premier message Negotiate3, le transcript exact et son domaine HMAC distinct. Les échanges2 ne gagnent ni champ3 ni permission Full. Après tout Grant, version et rôle restent immuables ; un refus3 ne devient pas une authentification2 compensatoire sur ce flux. Full3 exigera un ledger Complete et sa propre connexion explicitement authentifiée, sans conversion Stops→Full.

Le premier brouillon de test qui attendait coverage3 dans Status2 n'a jamais été exécuté ; il est corrigé avant Cargo. Le nouveau test vise seulement la négociation3 absente, tout en conservant les positifs Stop2. Auth3/Grant3/Status3, diagnostics Partial et retraite restent à implémenter et qualifier ; une Challenge3 seule ne livrera pas ces capacités. Les défauts de harnais relevés avant exécution sont traités séparément, sans modifier le comportement applicatif R8.

## 1er novembre — reprise STOP distincte de l'admission

La reprise des arrêts autorisés doit fonctionner lorsque l'admission ou le ledger de retrait est dégradé, sous réserve d'une racine, d'une authentification et d'une lease encore vérifiables. La première verticale ajoute un canal IPC explicitement limité aux arrêts, avant le scan lourd et la demande Full. Son authentification lie le rôle demandé ; restauration et reconnexion ne passent plus par un Register métier ou une permission Prepare. Le protocole2 annonce `offered_roles=["stops_only"]` lorsque l'admission est fermée. Un secret IPC absent dans une ancienne autorité n'est pas régénéré comme réparation.

La première implémentation, en validation, conserve le protocole1 et son `EnforcerClient` Full legacy. Le nouveau `EnforcerStopClient` et le mode `broker serve --recovery-only` demandent explicitement le protocole2 ; aucune conversion Stops→Full ou capacité FullV2 fictive n'est ajoutée. L'identité du ledger reste `Unverified`, sans reçu de finalité. La nouvelle dépendance `hmac = "=0.12.1"` réutilise digest0.10 déjà verrouillé : MAC standard, domaines client/serveur distincts, challenge et rôle liés, vérification via `verify_slice`. Le wire et la preuve legacy sont conservés ; aucun credential runner/fournisseur n'entre dans ce handshake privé.

Un retry doit rester possible dans le même epoch et acquitter la version exacte de la cible, sans effacer un Cancel ajouté pendant un ancien essai. La génération numérique d'invalidation ne prouve pas l'ordre des commandes : leur préfixe vient de la chaîne Journal effectivement vérifiée et conserve ses receipts exacts. Un vieux Cancel valide reste acquittable sans remplacer le plus récent ; même identité avec contenu divergent reste un conflit. Ni réservation reçue, ni thread démarré, ni transport vivant ne constitue un effet runtime ou une preuve de retrait. L'échec certain de démarrage d'un thread conserve une réservation réessayable ; un thread vivant avec runtime indisponible ne doit pas être dupliqué.

Après reproduction de l'abandon multi-Arm, R7 possède le lot indépendamment de son waiter : préparation avec les lecteurs retenus hors mutex, puis rétention groupée des cibles valides sous un seul verrou mémoire avant leurs nouveaux RPC. Une erreur de cible ne saute pas les suivantes. Les confirmations attendues restent liées à l'epoch et à la révision désirée courants, avec les tokens et les seize permis partagés existants ; le simple enqueue ou un ACK historique ne devient pas un résultat réussi. Cette possession survit à la disparition du waiter dans le broker vivant, sans prétendre survivre à un crash du broker hors reprise du journal durable.

Les revues imposent un ordre par Arm : classer la projection, rapprocher un Pending/final exact avant toute restauration de cette même cible, puis restaurer les RequiredStop restantes. Les cibles indépendantes continuent pendant le défaut d'un autre job. Après un epoch de reprise partielle ayant pu émettre un STOP, l'ancien Q ou le certificat Closing ne prouve pas le drainage du nouveau RPC : refuser la finalisation récupérée si cette intervention ne peut être exclue. Ce refus conserve la sûreté mais laisse la convergence à résoudre ; une annonce de transport n'est pas une observation d'effet.

Le ledger proposé utilise des deltas engagés par Arm, avec inventaire reconstruit et tombstones attendues, plutôt que des snapshots complets répétés. Le transport de reprise conserve déjà une lease gardien spécialisée O_RDWR, sur la même description/flock, sans parser ni réécrire son contenu. Le cache mutable Parsed/Tainted, les formats, la rétention, la quiescence et leurs preuves restent à implémenter ; PrivateFile général reste immuable. Le [contrat consolidé de supervision](BROKER_SUPERVISION.md) conserve aussi les budgets broker avant Pending, la monotonie V5 et les refus de reprise ambigus. Les premiers RED portent sur les API existantes et les vraies primitives Unix, sans moteur ni types futurs fictifs. Aucun G09/D5 ou gate n'est fermé par cette direction ; les chemins historiques ne sont pas convertis silencieusement.

## 1er novembre — provenance des builds et intégration du profil Docker

Les validations destinées à publication utilisent une cible Cargo dédiée au checkout, réutilisable pour ses changements suivants, sans partage entre worktrees de contenus différents. Une incohérence source/bibliothèque dans l'ancienne cible partagée est conservée sans attribution rétrospective ; une compilation neuve isolée établit seulement les résultats de son propre gel. Aucun clean, effacement de preuve ou relèvement de délai produit n'est utilisé comme correction. Les modes privés des captures ne doivent pas retirer le bit de traversée aux répertoires ni le bit d'exécution aux binaires.

Le profil Docker accepté est intégré avec ses formats V2 couplés, anciens formats inchangés et choix opérateur explicite. La revue a conduit à corriger la projection STOP sous blob surdimensionné puis l'indirection privée des métadonnées ; ses [gels et résultats](evidence/2026-11-01/docker-launch-profile/README.md) restent distincts. L'oracle EOF utilise désormais des barrières causales au lieu d'un sommeil arbitraire ; ses budgets de harnais n'expriment pas une nouvelle latence ou échéance produit. Les retraits de gardien et la réactivation sûre du contrôle restent des exigences ouvertes, sans faux terminal ou libération de quota.

## 1er novembre — manuel bilingue du produit complet et essais auxiliaires locaux

Le mainteneur demande un manuel du produit complet, organisé par contexte avec exemples de configuration : local, fournisseurs IA, Keycloak, Qwen local, combinaison locale et entreprise. La rédaction adopte cette cible complète ; preuves de fonctionnement et écarts du code restent dans les documents d'ingénierie. L'hypothèse éditoriale ne constitue ni une implémentation ni une qualification de production.

`README.md` est l'entrée anglaise et `README.fr.md` son équivalent français ; les guides de `docs/setup/` suivent la même paire. Un changement de contrat modifie dans le même lot les deux langues, exemples et commandes concernés. Les `.env.exemple.*` indiquent leur consommateur : Compose via `--env-file`, ou entrée privée importée explicitement pour les fournisseurs. La CLI ne source pas ces fichiers. Contrôle, IdP et inférence utilisent des projets Compose distincts dont les noms sont conservés sur tout le cycle de vie.

Les essais auxiliaires Keycloak, Qwen et générateur d'AC ne sont plus distribués. Les fichiers déjà suivis sont retirés de l'index et ignorés, avec conservation de chaque copie locale et de l'historique. Les synthèses datées restent dans les dossiers de preuves ; captures/instruments détaillés demeurent locaux. Les tests de sécurité, API, broker/runtime et autres comportements du produit restent suivis. Secrets et données existants ne sont ni remplacés ni supprimés.

## 1er novembre — une commande Rust de PKI de test

Le [générateur local](../demo-pki.md) répond au choix du mainteneur sans nouveau service ni dépendance NAS. OpenSSL/LibreSSL est appelé par chemin absolu sous environnement vidé, avec arguments séparés et délais ; son namespace, propriétaire, ACL et identité sont contrôlés avant chaque appel. Sortie exclusive0700 et fichiers0600, clés d'AC conservées privées, aucune installation de confiance/DNS. La table constante de sorties et sa collecte complète portent l'invariant des deux accès positionnels ; une évolution doit conserver cette correspondance.

Le TLS du test utilise Rustls sur une socket loopback retenue, après constat de l'incompatibilité de bind du s_server LibreSSL hôte. `tokio-rustls` reste seulement une dépendance directe de test, déjà transitive/verrouillée ; le lock n'ajoute qu'une arête, pas un composant ou paquet. [Preuves, quatre FAIL, revue et limites](evidence/2026-11-01/demo-pki/README.md). Aucun endpoint HTTPS produit ou cycle PKI de production n'est livré par ce générateur.

## 1er novembre — Keycloak, PKI de test simple et backend local partagé

Le mainteneur demande davantage de parallélisme, notamment la mise en place et les essais Keycloak pendant le chantier du broker, et confirme que toute occasion utile de déléguer des tâches indépendantes doit être saisie sans nouvelle relance. Cette obligation est inscrite dans [AGENTS.md](../../AGENTS.md), avec périmètres de fichiers, coordination des dépendances et économie des tests. Le profil reste une découverte explicitement activée, isolée des tenants et credentials existants, avec les quatre comptes du [contrat SSO](../sso.md). Le DNS local nécessaire peut être configuré en préservant les entrées existantes ; sur ce Mac, la résolution relève de `/etc/hosts`. Aucun changement de nom de machine n'est nécessaire à ce seul besoin.

Pour les certificats de test, le mainteneur retient une solution simple : un outil/script générant localement AC racine, intermédiaire et certificat serveur, avec clés privées protégées et refus d'écraser une sortie existante. L'automatisation du projet reste en Rust ; elle fournit les éléments utilisables par les clients et services de test, sans dépendance au NAS ni nouvelle infrastructure PKI. Les usages de confiance et les preuves TLS restent explicites.

Le profil du modèle local essayé pour Jev est réutilisé pour tester l'inférence d'entreprise : [Qwen2.5-0.5B-Instruct Q4_K_M](evidence/2026-10-30/local-judge/README.md), révision/quantification/contexte et image déjà consignés. Son protocole et son budget sous1Go ont passé ; son jugement de sécurité a échoué. Le backend peut être partagé, avec routes/profils, contexte, permissions, quotas et traces séparés ; il ne devient pas une autorité de décision. Existence actuelle du service, format compatible OpenAI/Claude, confiance TLS et parcours des clients restent à vérifier, sans repli cloud ni téléchargement d'un autre modèle implicite.

## 1er novembre — factoriser sans annoncer un gain non mesuré

Les checkpoints V2/V3/V4 réutilisent leurs bytes déjà validés, avec mêmes contrôles, caps, ordre de refus, formats et domaines. Les trois goldens sont relevés avant code puis figés ; aucune autorité en cache, barrière ou durée produit n'est supprimée. Le timeout d'un test outbox est reproduit puis séparé de son oracle fonctionnel : seule cette fixture utilise60s déjà admises par Writer, tandis qu'un canari conserve la sémantique timeout/queue/replay. [Neuf fonctions, checks, revue et preuves](evidence/2026-11-01/journal-cost/README.md#résultats-finaux-du-lot).

La comparaison du même graphe ne démontre aucun gain de latence ; le coût principal et H10 restent ouverts. Ni le build release ni ces temps debug ne qualifient un runtime, une capacité100 ou un retrait D5.

## 1er novembre — profil Docker lié au parent accepté, contrat approuvé

Le [contrat concret relu](evidence/2026-11-01/docker-launch-profile/README.md) reste dans le broker/runtime Rust et le journal existants. Nouveau choix opérateur explicite versionné, paire bindingsV2/Accepted2 strictement couplée, profil minimal exact privé et durable avant acceptation, scope authentifié/parent/intention/invocation engagés, seed distinct et contrôle juste avant le start préarmé. Les formats V1, credentials, plans fournisseurs et empreintes historiques restent exacts ; aucun changement implicite de choix au replay. Le profil ne constitue pas une nouvelle preuve d'identité.

Les métadonnées de preuve et le blob sont distincts : la reprise STOP n'ouvre pas ce dernier, mais audit/budget/stockage nécessaires à un append restent obligatoires. Un échec de ces prérequis conserve l'inconnue et les projections/enforcer prouvés, sans faux ACK. Aucun sceau contre mêmeUID/root, aucun témoin de complétion/fencing et aucune permission de retirer des slots n'en découlent. Le premier test de parser est écrit dans un checkout séparé ; code et qualification du profil restent à livrer. Aucun moteur, cloud, PKI ou service OS lancé par cette décision.

## 1er novembre — mesurer sans supprimer les barrières du journal

Après H10, séparer le coût des lectures/validations, des appels exacts `File::sync_all` et de la queue du Writer avant d'optimiser. Le probe est uniquement `cfg(test)`, opt-in et ignoré par défaut ; il exécute les corps applicatifs originaux sur un vrai journal neuf. Champs fermés, racine conservée seulement en mémoire, aucun contenu/credential/identifiant dans les métriques. Les temps inclusifs se chevauchent et le timeout reste coopératif, sans annulation d'une commande Writer déjà acceptée.

Les huit mesures aux heads0/8 confirment les décomptes de source mais montrent aussi une variabilité au même head ; sept fonctions ciblées passent. Elles ne reproduisent pas le graphe H10 de31révisions/866540octets, ne mesurent pas la capacité100 ni la performance CPU release et ne prouvent aucune cause de l'échec. L'observation passive du gardien attribué mesure un CPU propre non nul, pas le coût global ou par Arm. [Preuves, erreurs de harnais et limites](evidence/2026-11-01/journal-cost/README.md).

Aucune suppression de Full pré/post, CAS, floors, contrôles FD, synchronisations ou enforcement n'est autorisée par ces mesures. La prochaine correction doit être étayée sur le graphe plus riche et garder ses refus négatifs. Le coût des slots retenus ne constitue jamais une preuve de retrait sûr ; D5, reprise et G09 restent ouverts.

## 31 octobre — configuration indépendante des catégories de clients

La liste d'usages personnels, administrés, OIDC et sans Internet fournie par le mainteneur est non exhaustive. Couvrir les combinaisons par des axes indépendants et des profils documentés : topologie d'exécution, identité ai-guard, périmètres et permissions, client IA, abonnement/API/inférence interne, réseau/confiance et exploitation. Keycloak, Entra ID et les autres fournisseurs OIDC configurés ne déterminent pas le choix du fournisseur IA. Le rôle externe `admin-ai-guard` et les quatre comptes restent propres aux valeurs de découverte ; les mappings de rôles/claims sont configurables ailleurs. Le mode sans SSO conserve une identité locale et un parcours simple, sans IdP obligatoire.

Le [contrat de configuration et ses parcours](../sso.md#configuration-par-axes-indépendants) fixe les exigences, les diagnostics et les incompatibilités : pas de dépendance à un service public dans un profil strictement sans Internet, pas de repli silencieux ni de désactivation des invariants. La configuration effective et ses priorités sont validées côté contrôle ; les choix utilisateur restent bornés par les délégations. Documentation de cible uniquement, aucune combinaison supplémentaire n'est déclarée livrée ou qualifiée.

Complément IHM : une même application adapte ses vues utilisateur et administration aux permissions et configurations effectives. L'administrateur doit disposer d'une [synthèse unifiée à 360°](../ui.md#vues-utilisateur-et-administration-unifiée--cible-à-livrer) de son périmètre autorisé, avec accès aux détails, provenance et fraîcheur, sans dashboard par worker ni exposition implicite d'autres clients. Contrats et agrégation Rust, droits sur données/actions/exports et mise à jour du frontend font partie d'un même chantier à implémenter et qualifier ; le front `viewer` existant n'est pas présenté comme une livraison de cette cible.

## 31 octobre — images construites par le client et quatre comptes de découverte

Complément du mainteneur : fournir les Dockerfiles et la configuration documentée ; construction, registre et distribution interne des images appartiennent au client. Aucun engagement de publication d'images préconstruites. Le profil d'inférence interne doit porter URL, modèle, format d'API compatible OpenAI précisé, adaptation Claude, credential et chaîne publique d'AC, sans repli Internet ni désactivation TLS. [Contrat fonctionnel](../sso.md#inférence-interne-et-déploiement-sans-internet), à implémenter et qualifier.

La liste de découverte est remplacée par quatre comptes : `admin/admin` administre le realm ; `admin-ai-guard/admin-ai-guard` reçoit le rôle applicatif exact `admin-ai-guard` dans les claims ; `user-1/user-1` et `user-2/user-2` sont des utilisateurs normaux. Ce choix remplace les propositions `user_admin` et `ai-guard-admin`. Le rôle est validé et borné côté Rust, distinct de l'administration Keycloak et du contrôle `runner`. Les valeurs connues restent propres au profil de découverte loopback explicitement activé. Documentation uniquement : aucun realm, compte ou mécanisme SSO n'est créé par cette décision.

## 31 octobre — un échec observé ne doit pas devenir une absence d'activité

H10 conserve une FailureObserved locale mais aucun événement batch consultable, puis atteint600s d'attente. Étendre le rapport de `Execution.failure` aux erreurs sans provenance spécialisée : `broker_step=failure_observed` décrit seulement l'observation dans la phase courante, avec cause et effet inconnus. Les diagnostics natifs/runtime/broker reconnus restent prioritaires. La classification spécialisée peut rester partielle ; le rapport public a un repli fermé, sans sérialiser ni formater l'erreur arbitraire.

Utiliser le masquage/outbox/HTTP/ACK existant, sans journal parallèle ou dépendance. Une erreur de livraison peut encore empêcher le rapport ; elle reste signalée opaque. Le rapport n'annonce ni succès d'une commande dont le résultat est inconnu, ni terminal, arrêt, fencing ou libération de quota. La couverture concerne les erreurs parvenues à ce handler, pas panic/abort, ouverture refusée ou timeout externe. L'IO de publication est intentionnelle après erreur ; aucune IO, attente ou lecture d'horloge supplémentaire dans le callback de succès. Des contextes fermés autour du commit/reload ownership, de l'inspection et de l'échange Created localisent la frontière sans annoncer un POST/ACK ou une cause. API, événements v1 et valeurs historiques restent conservés ; seuls des labels fermés sont ajoutés.

Les prochaines décisions D5 doivent tenir compte du [cycle actuel des slots](evidence/2026-10-31/broker-runtime/d5-source/retirement-analysis.md) et des [sources Moby au commit observé](evidence/2026-10-31/broker-runtime/d5-source/moby-source.md). Cette lecture ne qualifie aucun moteur : retrait absent, Prepared/ObserveOnly distincts, requête tardive et réutilisation d'un CID comme nom sur un moteur administrable restent à prouver. Aucun nettoyage de ressources ni retrait de gardien n'est autorisé par la seule observation d'absence.

## 31 octobre — Draft acquitté et origine du snapshot préclaim

H9 a réellement publié `slot_phase_mismatch` avant claim, sans sample local de l'erreur. L'expiration reste une hypothèse. Ajouter aux seuls retours d'échec concernés la phase, la génération, prepared_once et la clock validée du slot helper déjà lu. L'origine `helper_slot` reste distincte de `native_sample` ; une clock invalide est omise et signalée, une absence reste inconnue. Aucun nouveau sample, RPC ou travail externe sur succès, aucun texte arbitraire, terminal, fencing ou quota déduit de ces données.

Le port privé de mutation du runner retourne un Draft lié à l'opération, au scope et au head du reçu Writer réussi, avec le candidat exact soumis. Une erreur ou un résultat inconnu ne retourne aucune donnée confirmée ; un conflit recharge et réapplique. Le replay ACK, chargé strictement, garde `fresh=false`. Vérifier le contexte avant Register puis réutiliser ces données retire seulement la relecture Full caller après Register. Le head est historique, sans garantie latest ni permission de start ; une révision devenue obsolète peut provoquer un refus conservateur. Les mutations ultérieures conservent Full/CAS, pending/ACK séparés, outbox, Cancel, planchers, bindings et synchronisations. Aucun cache de capacité ni changement persistant/public. Les copies ont un coût ; aucun gain temporel réel annoncé avant essai.

À la demande du mainteneur, porter le budget global du harnais à600s pour préparation/reprise, sans modifier Arm worker5s, deadline d'origine et oracles de faute/arrêt. Le harnais consulte au plus une fois par seconde le premier diagnostic via le filtre API existant et ne conserve que huit métadonnées validées. Sa limite globale n'est jamais une rallonge d'exécution autorisée. [Preuves et limites](evidence/2026-10-31/broker-runtime/README.md).

## 31 octobre — préclaim diagnostiqué et adaptation lifecycle sous le verrou existant

H7 atteint une Arm worker ACKée puis une erreur locale avant claim, hors de la couverture D3. Ajouter les étapes fermées `broker_step` et les diagnostics Register/BeforeClaim : aucune chaîne d'erreur arbitraire sérialisée, aucun sample inventé. La factory Register valide les métadonnées uniquement sur erreur ; `register` reste inchangé. Le Ready public partage le même corps et conserve ordre des gardes, codes, horloge, santé, génération, état et échéance. Ces données restent informatives avec effet inconnu et n'accordent aucune permission de start.

Le writer effectuait un Fullload d'adaptation V3/V4, puis le Journal rechargeait intégralement avant mutation et après publication. Déplacer seulement cette adaptation dans un port interne du Journal sous son mutex existant : une mutation lifecycle passe de trois Fullloads à deux, sans cache ni retrait de préload, postload, fsync, CAS, floors ou recontrôle des bindings. Préserver les événements/ACK V4 exacts et sa règle writer `expected==head`, même au rejeu obsolète ; les ports publics gardent refus de downgrade et contrats historiques. L'élimination de cette duplication est établie en source, sans revendication de gain mesuré ni de correction de la deadline réelle. [Preuves du chantier](evidence/2026-10-31/broker-runtime/README.md).

## 31 octobre — diagnostic typé sans nouvelle autorité de lancement

Les deux premières tentatives Docker du broker permanent échouent après claim durable mais avant Running ; `worker/unavailable` ne permet pas de distinguer Prepare, dernier garde et transport runtime. Ajouter des contextes typés privés aux points de refus existants et un payload version1 `broker.batch.failure`, livré par le chemin V4 de masquage/enqueue/HTTP/ACK déjà présent. Aucun texte arbitraire d'erreur, argv, credential ou configuration n'est sérialisé. Une erreur inconnue ne reçoit pas de cause inventée ; transport Prepare inconnu et refus explicite restent distincts. Le sample d'horloge est celui déjà lu par le contrôle, parfois absent, sans faux horodatage de l'erreur.

Conserver le wire IPC et ses codes, les formats du journal, l'unique permission de start, l'Arm/deadline d'origine et l'adjacence garde→spawn. Aucune vérification, nouvelle lecture d'horloge, attente ou IO n'est ajoutée au chemin de succès. Le diagnostic est informatif, avec `runtime_effect=unknown` ; il ne certifie ni absence d'effet, ni arrêt, ni fencing et ne libère aucun quota. Une livraison incomplète reste signalée sans prétendre que l'événement est absent ou durable. Les tests logiciels et la revue sont distincts de l'émission réelle, encore NOT_RUN. [Résultats et limites](evidence/2026-10-31/broker-runtime/README.md).

## 31 octobre — acteur STOP restreint et diagnostic de reprise

Conserver un seul acteur, une seule file bornée et le même FD de lease par profil. Son admission choisit une capacité métier complète ou une capacité STOP restreinte ; cette dernière ne permet ni chargement métier, ni réservation, ni permission de lancement, ni conversion publique vers le writer complet. La restauration transmet la lease retenue à cet acteur sans fenêtre de déverrouillage. Les planchers et identités déjà observés sont conservés, y compris le hash des rejets : le transfert sous la même lease ne réinitialise ni leur classe ni leur contenu accepté.

La seule nouvelle mutation admise par la capacité STOP est `CancelRequested`, construite depuis la chaîne confirmée et publiée par le mécanisme CAS/fsync commun. Les données du runner, la supervision, les événements et les reçus antérieurs restent inchangés. Les collisions de commandes, événements et inputs d'export sont refusées. Une anomalie de schéma dont les octets et entrées sont tous comptables peut conserver cette mutation ; une taille inconnue, un inventaire tronqué ou un parcours non sûr refuse la nouvelle publication. Un Cancel déjà durable garde sa possibilité de livraison aux seules cibles prouvées. La voie métier garde ses lectures strictes avant **et après** publication, y compris des bindings fournisseur.

Un résultat après enqueue perdu reste inconnu : conserver son UUID et permettre sa résolution/reprise sans nouvelle invalidation de génération ni effacement par un diagnostic partiel. Le refus d'une nouvelle action métier reste appliqué pendant cette ambiguïté. L'authentification fraîche runner, tenant, namespace et protocole reste nécessaire avant tout accès au profil. Une autorité de supervision inactive ferme les actions métier, mais ne retire pas la possibilité d'enregistrer un arrêt authentifié ou de lire ses métadonnées.

Le RPC local additif `RecoveryStatus` et le CLI `broker recovery-status` ont une réponse distincte de `Status`. Ils exposent le head confirmé, les identités des annulations et les armements d'origine, le mode de capacité, les inconnues et la provenance `confirmed_journal`. `runtime_evidence=not_queried` interdit de les interpréter comme une observation d'arrêt ou une libération de quota. Ils ne créent pas un namespace absent. Ils nécessitent cette version du service ; un ancien service refuse la commande inconnue. Aucun endpoint HTTP ni changement de format persistant n'est introduit. La [validation du lot](evidence/2026-10-31/stop-only-actor/README.md) sépare logiciel et qualification moteur.

## 31 octobre — rejeu causal des annulations, checkpoint44324a7

Cette décision décrit le checkpoint précédent. Les cas de premier Cancel et d'acteur dégradé alors ouverts sont traités en logiciel par le lot ci-dessus, avec qualification moteur toujours requise.

La régression du handler reproduit un Cancel durable dont la première livraison échoue puis dont le rejeu ne retente rien. Corriger dans les composants existants : chaque commande conserve une frontière éphémère immuable, égale au nombre d'opérations de supervision à sa première apparition confirmée. Seules les Arms nées avant cette frontière et actuellement acquittées sont ciblées ; un ACK tardif d'une ancienne Arm reste inclus, un export postérieur reste exclu. Aucun nouveau champ JSON, domaine de hash, claim, Arm, permission de lancement, échéance ou quota n'est créé par ce rejeu.

Une projection STOP typée du writer vivant réutilise le vérificateur du reader de récupération, sans ouvrir le blob de credentials ni construire de job métier. Elle partage l'Arc du FD de lease déjà acquis, conserve les planchers anti-retour et les bornes d'observation du writer, synchronise ses métadonnées et leurs parents avant retour. La projection est limitée au job demandé : elle ne certifie pas l'inventaire des siblings, les quotas physiques ou la complétude globale du namespace. Une preuve partielle conserve les cibles connues pour tentative puis signale la réconciliation nécessaire ; jamais un zéro cible complet par défaut. Le port du gardien ne modifie pas la génération partagée lors du rejeu, garde les identités/receipts/deadlines d'origine et borne la livraison. Un ACK de livraison n'est ni un terminal runtime ni une libération de quota.

Les cas de premier Cancel sans credential durable, d'ouverture du writer strict impossible et de convergence automatique après perte du transport restent des critères obligatoires à traiter et qualifier. La lecture blob-free d'un writer déjà ouvert ne ferme pas ces cas à elle seule. Code et tests sont en intégration ; le RED du handler constitue une preuve de défaut, pas une qualification du gardien ou de Docker. Ce chantier ne clôture aucun gate.

## 31 octobre — intégrité et durabilité de la publication d'export

Correction retenue dans les frontières existantes : l'autorisation d'un parent d'export inclut ses ancêtres, leurs propriétaires, modes, ACL et filesystem supporté. Le namespace doit appartenir à root ou au compte de contrôle et interdire les modifications par d'autres UID ; l'exception existante des répertoires sticky appartenant à root reste contrôlée. Une allowlist seule ne garantit pas ces droits. Les capacités FD sont conservées et revalidées pendant l'export. Le contrôle ne répare jamais les permissions d'un chemin existant et ne propage pas cette politique aux sources non fiables.

Avant de retourner un succès, synchroniser les fichiers après leurs données et modes finaux, les répertoires créés des feuilles vers la racine de staging, puis le parent après le renommage exclusif. Les répertoires implicites comptent dans une borne explicite. Le fait d'avoir renommé et la durabilité acquise sont distincts : toute erreur après le renommage conserve la destination et produit un résultat inconnu à réconcilier. Aucun remplacement, adoption ou nettoyage automatique de cette destination au retry. L'événement de succès reste postérieur à ces barrières ; la fenêtre avant sa naissance durable dans l'outbox ne devient pas une transaction globale filesystem/audit.

Les régressions utilisent le vrai filesystem et des fautes de contrôle après de vraies opérations ; elles ne qualifient pas une panne électrique, des erreurs matérielles de disque ou un adversaire root/même UID. La durabilité préalable des ancêtres externes et la matrice de stockage restent à qualifier. Cette décision ne clôture aucun gate ; les preuves et limitations du lot sont consignées après vérification.

## 31 octobre — identité individuelle, SSO client et découverte préconfigurée

Choix explicitement confirmés par le mainteneur : traçabilité complète de l'utilisateur aux délégations/actions/effets, SSO facultatif mais testé, fournisseur configurable, client public OIDC Authorization Code + PKCE S256 sans secret client distribué. ai-guard intègre le SSO du client et ne devient pas fournisseur d'identité ; le mode local nominatif hors ligne conserve le même contrat d'autorisation/audit. Identité humaine, identités d'exécution et authentifications Codex/Claude restent distinctes. Les restrictions de rôle et de tenant sont appliquées côté Rust ; les traces déclarées ne deviennent pas des identités vérifiées.

Fournir un parcours de découverte Compose avec une clé API du fournisseur choisi, ainsi qu'un profil Keycloak explicitement activé, conteneurisé et préconfiguré. La proposition initiale de deux comptes (`admin/admin`, `user/user`) est remplacée par les quatre comptes du complément ci-dessus. Les accès restent locaux loopback, les versions sont épinglées et aucune donnée/clé existante n'est remplacée. Ces identifiants publics sont propres à l'essai ; ils ne constituent pas des valeurs par défaut de déploiement normal. Aucun nom de fichier ou port évoqué comme exemple n'est imposé.

Environ cinq minutes est une cible ergonomique à mesurer, sans promesse ni garantie ; documenter les prérequis, téléchargements et étapes réelles. La démo doit montrer une authentification et une exécution réellement attribuées, avec les contrôles normaux du produit, sans données d'activité fictives. Elle ne vise pas à exploiter ou qualifier un Keycloak de production pour le client. Livrer documentation de découverte et raccordement du SSO d'entreprise, configurations et tests en même temps que le code.

Le [contrat fonctionnel](../sso.md), les fonctionnalités du [plan](IMPLEMENTATION_PLAN.md) et la [matrice de qualification](TEST_STRATEGY.md#identité-individuelle-sso-et-découverte--à-qualifier) détaillent l'acceptation. **Décision et documentation uniquement à ce stade** : aucun connecteur OIDC, realm, profil Compose ou test réel supplémentaire n'est revendiqué livré par cette entrée ; aucun gate clôturé. Le stockage et les frontières de déploiement existants sont conservés ; un changement structurel ultérieur conserve son obligation de proposition motivée.

## 30 octobre 2026 — exécution des tests et vrai Codex dans un worker

Le mainteneur demande de confier aux sous-agents Luna l'orchestration et l'exécution des tests, de privilégier les comportements réels et les vérifications ciblées, sans relance systématique de la matrice E2E. Il autorise un vrai Codex dans un worker pour la qualification, sous les contrôles de credentials et de confinement applicables ; cette autorisation ne donne aucun accès à une infrastructure cloud ou PKI externe. Depuis le 29 novembre, sous la coordination de Claude Code, le coordinateur choisit l'équivalent disponible pour les tests et le nomme dans le mandat (`AGENTS.md`, §Notes par outil). L'autorisation d'un vrai Codex comme client produit (G07) est distincte de l'arrêt de Codex comme coordinateur. Les résultats historiques obtenus avec l'alias `haiku` ne sont pas rétroactivement qualifiés Haiku 5.5 (`claude-haiku-5-5`).

## 30 octobre 2026 — signature visuelle OVPT

Le mainteneur fournit deux visuels OVPT, logo blanc sur noir et bannière noire sur fond clair, et demande leur adaptation au logo et à l'icône de l'onglet. OVPT devient la signature visuelle ; ai-guard reste le nom du produit. Sont préservés le mot-symbole massif, les lettres nettes, l'espace, le séparateur sobre et la devise « Omnia Vincit Progressus Technologicus ». À 16–32 px, une déclinaison lisible remplace une bannière comprimée. Aucun effet orbital ou 3D, aucune police distante ni propriété juridique déduite des visuels. Détail et réalisation : [ui.md, complément OVPT et thème sombre](../ui.md#complément-ovpt-et-thème-sombre--demande-du-30-octobre-2026).

## 30 octobre 2026 — langage du front

Le mainteneur autorise TypeScript, JavaScript ou Python pour le frontend. TypeScript est conservé pour le front existant et ses tests JS/TS ; tout autre code applicatif et toute automatisation propre au projet restent en Rust. Source : consigne inscrite dans `AGENTS.md` depuis la base `fa75d6ef` (30 octobre). `AGENTS.md`, §Architecture et langages, porte la règle sans date.

## 30 octobre — révisions de supervision V2 dans le journal existant

Décision d'implémentation à l'intérieur du broker permanent déjà autorisé : enveloppe typée V2 avec domaine de hash propre, payload runner V1 conservé et vrais DTO de décision/admission/arm/claim/helpers/export. Pas de JSON libre nouveau ni fichier de supervision parallèle. La promotion conserve rev0/bytes/plans historiques et refuse tout préfixe V1 ayant contenu managed ; une tête vide ne suffit pas. Après V2, aucun retour via advance V1, même en replay. Les requêtes naissent pending dans une révision durable avant leur réponse connue ; helper préparé avant owned. L'autorité complète reste dans le vrai contexte managed, obligatoire dès préparation runtime, sans duplication déclarative. Les reçus référencés et parents historiques sont liés causalement, sans constituer une preuve d'authenticité ou un permis rechargeable.

Le [contrat actif](IMPLEMENTATION_PLAN.md) fixe API, bornes, propriété des fichiers et acceptation. Le gel5 a ses [preuves logicielles ciblées](evidence/2026-10-30/broker-checkpoint-v2/README.md) : six fonctions et26canaris PASS, fmt/Clippy/release et corrections de revue traitées. Le raccord au reducer Store reste pur/craté et ne change ni SQL ni état live ; le loader garde la comparaison canonique complète après suppression d'une seconde désérialisation V2 redondante. Deux dérogations Clippy locales justifient les enums de snapshots bornés, sans changement de wire. Ce format ne livre ni IPC, ni échéance autonome, ni fence D5, ni restauration d'autorité. Ces mécanismes et les faits locaux de cycle de vie avant admission exigent leur propre code et leurs essais ; G09 reste FAIL.

## 30 octobre — bootstrap3 exclusif, sans réactivation implicite

Une nouvelle factory conserve le backing réellement créé par O_EXCL et le garde d'initialisation, réutilise l'init2, puis libère ce garde avant le backup/migration3. Parent cible et parent backup reçoivent leurs barrières d'ancêtres. Retour actif seulement dans cette origine neuve ; copier, restaurer ou rouvrir une base ne l'active pas. Le chemin historique reste en schéma2 par défaut.

Le gateway propose une option explicite de création de stores neufs, pas une commande de récupération : backup privé distinct par tenant, aucune réparation/écriture de fichier existant, erreur avant serve avec partiels conservés. Les chemins privés des clés configurées sont retenus sans changer le JSON du registre ; comparaison dev/ino/ancêtres pour séparer backup et répertoires credentials connus. L'image prépare `/run/secrets` en1000/0700 pour ces contrôles, avec projections de fichiers0444 readonly. La qualification Docker comparative vérifie ce besoin réel, sans reconstruire toute la chaîne multi-stage ni remplacer QA. [Preuves, décisions de revue et limites](evidence/2026-10-30/supervision-bootstrap/README.md).

## 30 octobre — opération physique et tentative centrale distinctes

Le handle runtime du worker conserve l'opération du plan/intention, comme le produisent worker_spec et le runtime et comme le vérifie déjà la reprise. L'attempt UUID du Store identifie la tentative centrale et ses mutations ; il ne remplace pas cette opération physique. Le nouveau validateur du journal est corrigé selon le producteur, sans accepter indistinctement les deux UUID ni réécrire les anciennes exécutions. Les helpers gardent leur opération propre. La fixture précédente partageait l'hypothèse incorrecte du consommateur : elle est corrigée et ses premiers PASS ne sont pas attribués au vrai parcours. [Preuves et limites](evidence/2026-10-30/journal-context/README.md).

## 30 octobre — persistance privée du broker et codec strict

Le [journal v1](BROKER_JOURNAL.md) conserve des enregistrements immuables et un pointeur publié sous verrou, dans un namespace privé distinct des bases SQLite. L'acceptation engage le Submit exact, le scope fourni par le contrôle, l'intention, les bindings durables et la révision initiale ; elle n'accorde aucune autorisation runtime. Rejouer l'opération utilise cet engagement et les sources retenues, sans résoudre à nouveau Auto ni rouvrir le credential utilisateur. Une réservation partielle reste explicitement interrompue après perte de son propriétaire.

La validation d'un checkpoint utilise les vrais types privés existants. Une comparaison entre les clés du JSON d'entrée et sa resérialisation rejetait à tort un champ connu nullable omis par `skip_serializing_if` ; ce défaut a été reproduit. L'adaptateur [serde_ignored](https://docs.rs/serde_ignored/0.1.14/serde_ignored/) signale les champs ignorés pendant cette désérialisation, sans dupliquer tous les types ni conserver les chemins dans les erreurs. Version verrouillée0.1.14, sans mise à jour des autres paquets ; les lecteurs historiques restent inchangés. Les cas nullable connu, inconnu nul, approbation et document JSON surnuméraire gardent des régressions distinctes.

Les plafonds bytes/entrées/jobs/révisions protègent l'admission au journal ; ils ne remplacent pas des quotas physiques de stockage. Les erreurs et SIGKILL sur filesystem réel vérifient les frontières effectivement instrumentées, pas une panne électrique ni une résistance à root/même UID. Le contrôle des hardlinks précède toute ouverture pour préserver les locks POSIX SQLite du même processus. Les limites de plateforme, l'absence d'anti-restauration après redémarrage et la qualification du futur ordonnanceur restent explicites ; aucune activation de service ou migration n'est induite par ce lot.

## 30 octobre — identité immuable et acceptation durable distinctes

Cette décision décrit le lot d'intention antérieur. Le composant journal a depuis été implémenté avec les preuves et limites de la décision ci-dessus ; son raccord au service demeure ouvert.

`ExecutionIntentV1` porte l'invocation et les références initiales du vrai RunPlan, sans ses états managed. Format1 distinct des plans1/2/3 ; JSON canonique aux clés ordonnées et domaine SHA256 `ai-guard.execution-intent.v1` suivi de NUL. La lecture historique reste inchangée ; une identité initiale absente ou déjà approuvée n'est pas réparée lors de la projection. Snapshots publics à champs privés et diagnostics opaques, pas de source de credential relue ou d'Auto résolu à nouveau. [Validation et revue](evidence/2026-10-30/broker-intent/README.md).

Le hash ne prouve ni un binding réellement présent, ni les bytes d'un credential manuel, ni une autorisation tenant. Avant ACK, le journal devra lier immuablement l'opération, le Submit exact et son périmètre authentifié aux bindings durables des handoffs manuel/fournisseur, y compris l'absence explicite de credential. En manuel, persister depuis le PrivateFile initial retenu et synchroniser avant marqueur ; le Snapshot éphémère actuel ne suffit pas. Rejeu sous verrou : même engagement/binding, sans source relue ni Auto ; binding absent/altéré refuse admission et premier start. Le binding plan3 existant conserve son digest et son identité. Ce journal reste à implémenter/tester ; aucun droit de start ou de reprise n'est conféré par le composant pur.

## 30 octobre — API v1 et producteur d'horloge de supervision

Les contrats du Store3 disposent de neuf routes HTTP sous `/api/v1` uniquement, sans alias nouveau `/api`, bind legacy ni commande d'activation. Les guards existants authentifient le tenant et vérifient le rôle avant toute extraction de corps ; chaque opération helper retrouve son armement et son parent réels dans cette base. Les prélectures d'admission écartent les demandes invalides et l'autorité inactive avant l'évaluation externe ; un rejeu durable n'appelle pas Jev. Les transactions du Store restent seules habilitées à réserver, consommer et refuser. Une prélecture n'élimine pas une concurrence ou une invalidation postérieure, ni plusieurs évaluations simultanées avant le premier commit.

Le producteur Rust `NativeHostClock` retient l'identité de boot et les paramètres natifs à sa construction, puis produit un compteur continu entier avec erreurs typées, sans UTC de secours ni lecture de fichier par échantillon. Linux utilise `CLOCK_BOOTTIME` ; Darwin utilise `mach_continuous_time` et une conversion entière vérifiée. Références primaires : [Linux timekeeping](https://www.kernel.org/doc/html/latest/core-api/timekeeping.html), [ABI Apple XNU](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/mach_time.h). L'identité de boot n'est ni une identité tenant ni une permission. Les consommateurs doivent encore vérifier méthode, boot et progression, conserver l'échéance et déclencher l'arrêt indépendamment des IO.

Ce lot prépare le service permanent autorisé, sans le remplacer : schéma2 par défaut, pas de migration/activation CLI, pas de réactivation au redémarrage, d'ordonnanceur, d'IPC ou de gardien livré. Qualification native limitée au macOS testé ; Linux, sommeil/reprise, reboot et fencing D5 restent ouverts. Les [preuves propres au lot](evidence/2026-10-30/supervision-api-clock/README.md) distinguent logiciel et effets runtime.

## 30 octobre — arrêt strict et politique helper commune

Les chemins possédant un snapshot runtime complet utilisent un port d'arrêt qui compare identité, image, configuration/version, restart et ressources avant effet. Une divergence ou inspection inconnue conserve l'incertitude sans kill ; l'observation après effet reste nécessaire. Le port legacy sans baseline n'est pas une alternative pour les futurs armements. Aucun terminal, quota ou cleanup supplémentaire n'est déduit d'un retour Created non-running. [Correctif relu et vérifié](evidence/2026-10-30/runtime-stop-snapshot/README.md) ; la perte de durée après SIGKILL du CLI reste un FAIL réel distinct.

La spec helper est dérivée par la même fonction Rust côté contrôle et broker, avec un domaine de hash propre. Elle ne reprend ni le hash de la commande métier ni son preset TTY : tar reste preset2/réseau coupé/sans credential et borné à120s. ImportVerification est une finalité distincte du scan final ; avant premier start v3, sa preuve centrale doit correspondre à l'import et au manifeste admis, y compris dans le flux normal. Les [DTO préparatoires](evidence/2026-10-30/supervision-contract/README.md) sont vérifiés ; le Store et le broker ont leurs validations séparées, sans activation implicite ni annonce de qualification.

## 30 octobre — supervision du broker autorisée

Le mainteneur a répondu **« Implémenter la proposition (recommandé) »** après soumission de la [direction relue](BROKER_SUPERVISION.md), conformément à AGENTS.md : même binaire Rust en broker permanent, IPC local privé, échéances durables et gardien TTY local pour survivre à la mort du CLI. Accord pour implémentation, configurations déclaratives et tests ; aucune installation/charge de service OS, opération cloud/PKI ou destruction de données existantes autorisée par cette réponse. Aucun code de ce service n'est encore livré à ce jalon ; le correctif HTTP est intégré et vérifié avant d'engager la supervision.

Une revue de constructibilité a relevé puis fait corriger trois conditions : intention immuable distincte du checkpoint RunPlan mutable, gardien de terminal avec FD/état retenus avant raw et restauration indépendante de Drop, arrêt préarmé ne dépendant pas d'un fsync ou mutex du journal à l'échéance. Elles sont fermées au niveau conception, pas par des tests. Fencing d'un start ambigu et récupération d'un broker macOS vivant figé restent des capacités/preuves à développer ; une approbation structurelle ne les accepte pas comme risques de release.

## 30 octobre — authentifier avant extraction applicative

Défaut reproduit sur le vrai routeur et HTTP local : le JSON ou la query pouvait être traité avant l'identité, et un client sans token gardait sa requête en attente de corps. Choix : guards Rust typés `FromRequestParts` en premier paramètre de chaque handler protégé, rôles vérifiés avant JSON, sans ajouter un second middleware d'authentification. Index des digests construit depuis la configuration de confiance et partagé ; tenant/Store restent issus exclusivement de cette identité. Aucun changement d'API métier, de base, d'audit ou de hash de décision.

Le partage immuable concerne aussi politique, redactor et client Jev : garder seulement l'index en Arc aurait encore recopié le dictionnaire de secrets au clonage de l'état Axum. Bearer borné à4096octets, refus des headers ambigus et des credentials configurés avec espace blanc ; fichiers historiques et identité invalides échouent sans autorisation partielle. Les contraintes de fichiers existantes ne sont pas élargies. [RED/GREEN, 51 tests ciblés et revue](evidence/2026-10-30/api-auth/README.md). Résistance aux connexions lentes, drainage HTTP et performances sous charge restent à qualifier séparément.

## 30 octobre — contrat Jev réel confirmé

Le mainteneur fournit l'exemple TypeSafe : `POST https://api.typesafe.ai/v1/systemone`, Bearer et modèle demandé `jev-latest`. Le client Rust existant conserve sa question `choice` pour les trois issues `allow|deny|review`, plutôt que remplacer une décision à trois issues par le `noul` de l'exemple. Le contrat accepte les deux types ; [référence HTTP](https://docs.typesafe.ai/api/system-one) et [Choice](https://docs.typesafe.ai/primitives/choice) vérifiées le 30 octobre. L'alias demandé et le modèle retourné restent distincts, car [l'alias évolue](https://docs.typesafe.ai/models).

Le header long contexte reste absent : l'état minimal de décision ne le nécessite pas. Le [fournisseur](https://docs.typesafe.ai/models) signale une dégradation de précision et de délai pour ce mode. La clé reste dans le contrôle via un fichier privé dédié ; l'activation réseau/Compose demeure explicite. Renseigner un `.env` ne démarre ni Jev ni un worker et n'autorise aucun envoi de projet. Un seul appel réel synthétique a ensuite vérifié le contrat, sans retry : réponse `jev-1.14.0`, audit valide après réouverture. [Preuves](evidence/2026-10-30/jev-real/README.md). Sa réussite ne qualifie pas la sémantique générale ni le produit.

Le premier candidat local `Qwen2.5-0.5B-Instruct Q4_K_M` a respecté le plafond de 1 Go au cours de deux inférences Docker (pic cgroup 777 912 320 octets), mais a répondu `allow` à une suppression. **Candidat refusé pour autoriser des actions.** Le protocole et le budget mémoire ne prouvent pas la qualité des décisions ; aucune recherche répétée de prompt vert ni levée des refus Rust.

## 30 octobre — trois moteurs Jev, petit modèle et budget de tests

Choix explicite du mainteneur : conserver Jev réel, fournir une approche Rust sans modèle avec limites sémantiques incomplètes/imparfaites annoncées, et proposer un moteur local Jev-like dans Docker/Podman. La suggestion Gemma est remplacée par une sélection adaptée, déléguée à l'orchestrateur, au plus4B de paramètres et cible500Mo–1Go de RAM. Modèle, révision/quantification/contexte et limites sont modifiables. Respect mémoire à mesurer sur moteur réel, pas à déduire du nom du modèle. Les embeddings Qwen suggérés sont une référence de besoin, pas un choix irrévocable ; vérifier l'adéquation d'un modèle textuel au classement de décisions.

Le moteur sélectionné et ses limites sont visibles/audités. Aucun basculement silencieux, aucune levée d'un refus impératif, aucun remplacement du confinement par Jev ou un modèle. Notre code d'adaptation reste Rust ; runtime tiers éventuel épinglé et isolé. Clé Jev reçue, conservée privée, jamais confiée au worker ; endpoint/modèle ensuite confirmés ci-dessus. La sélection commune des trois moteurs et l'adaptateur local restent à implémenter/qualifier selon le code réellement disponible.

Le mainteneur demande de limiter les tests fournisseur : prochains essais Claude sur `claude-haiku-5-5`, pas d'alias ni de fallback, tests ciblés et pas de campagne E2E automatique. L'identifiant est confirmé par le [guide officiel Anthropic](https://platform.claude.com/docs/en/models/haiku-5-5/migration-guide). Aucun appel modèle n'est effectué pour vérifier cette documentation.

## 30 octobre — fournisseurs dynamiques et dashboard cloud unifié

Choix explicites du mainteneur : Codex CLI et Claude Code, chacun avec abonnement ou clé API, résolution dynamique des capacités et du mode, sélection explicite prioritaire et aucun basculement silencieux vers une API facturée. `.env` local privé autorisé, ignoré par Git et exclu du workspace ; transmission du seul sous-ensemble utile via le handoff du contrôle. Aucun cache OAuth/keychain hôte extrait implicitement. Chaque parcours exige sa qualification réelle.

Le client cloud dispose d'un dashboard unique pour tous ses agents/workers, y compris sur plusieurs brokers/hôtes/runtimes ; aucun accès par dashboard de worker. A/B restent isolés par l'identité authentifiée. Le control plane existant agrège registre, événements, quotas et usage avec provenance/fraîcheur et états partiels visibles. Pas de microservice nouveau obligatoire. Workload identity, transports distants, reprise et capacité100 restent à implémenter et prouver. AGENTS.md et les contrats architecture/tenancy portent ces exigences ; leur inscription ne constitue pas une livraison.

## 29 octobre 2026 — Conserver la base et les frontières existantes

Rust/axum/tokio/SQLite et le frontend TypeScript statique sont conservés. Aucun nouveau moteur de stockage, bus ou service n'est introduit. Le contrôle multi-client est développé dans le domaine commun ; Kubernetes reste un adaptateur à réaliser. Les anciens documents indiquant des fonctions absentes ne diminuent pas la cible.

Git ne contenait aucun commit au départ et tous les fichiers étaient non suivis. Les agents travaillent en place avec propriétaires exclusifs, copies de comparaison temporaires et revue indépendante ; aucun commit global du travail antérieur ni suppression de fichier n'est effectué.

## 29 octobre 2026 — Identité et base d'audit

Un registre versionné de références de fichiers permet plusieurs tenants, chaque credential runner/viewer sélectionnant sa base. Le mode historique conserve l'identité `local`. Une base non vide historique n'est jamais automatiquement transférée à un autre client. Les API `/api/v1` sont ajoutées avec alias `/api` pour conserver les clients locaux. Les fonctions registre/quota/relais/usage ne sont pas simulées par ce lot.

## 29 octobre 2026 — Licence

Le mainteneur a donné latitude de choix pour une licence ouverte (« open bar la license »). Choix de l'orchestrateur : **Apache-2.0**, texte officiel inchangé dans `LICENSE` et identifiant SPDX dans Cargo. Source : [texte officiel Apache](https://www.apache.org/licenses/LICENSE-2.0.txt). Aucun propriétaire de copyright, adresse de contact ou dépôt distant n'est inventé. Le canal privé de signalement reste une décision préalable à la publication.

## 29 octobre 2026 — Audit avant progression fonctionnelle

La revue indépendante a reproduit des acquittements d'audit incompatibles avec des schémas SQLite inattendus et une fenêtre d'altération externe non détectée. Ces P0 sont traités avant les décisions idempotentes et le registre des workers. La conception doit refuser les schémas incompatibles avant mutation, valider l'audit au démarrage et détecter les changements externes avant une nouvelle écriture durable. Elle ne prétend pas résister à une réécriture complète du stockage par son administrateur.

## Proposition au mainteneur — publication locale des services sur Docker Desktop

**Constat réel, P1 déploiement :** image contrôle construite, gateway/dashboard sains sur leur réseau interne, mais aucun port réellement publié sur le poste. Les demandes éphémères puis explicites `127.0.0.1:48787:8787`/`127.0.0.1:48400:4000` sont présentes dans HostConfig, tandis que NetworkSettings.Ports reste vide ; curl loopback échoue. Le smoke n'a pas lancé de worker, faute d'endpoint. Environnement : Desktop 4.97.0/Engine29.9.2 ARM64, Compose5.6.1. Les Compose livrés utilisent la même topologie exclusivement interne.

La [documentation Compose](https://docs.docker.com/compose/how-tos/networking/#internal-networks) précise l'absence de passerelle et le fait qu'un second réseau normal redonne une sortie Internet. La [réponse Moby](https://github.com/moby/moby/discussions/53256) explique pourquoi la publication dépend d'un réseau avec passerelle et propose un proxy séparé pour conserver le service interne isolé. Le constat du dépôt vient des inspections/connexions réelles ; la source externe étaye l'explication.

**Option recommandée, soumise avant réalisation :** ajouter un petit relais d'entrée HTTP Rust de confiance, comme sous-commande du même binaire et même image, dans un conteneur de contrôle distinct connecté à un réseau de publication et au réseau interne. Il expose seulement les deux ports hôte loopback vers les services configurés : gateway et dashboard conservent chacun leurs droits et leur protocole. Le relais ne monte aucun credential, volume de données, projet ou socket moteur ; il ne journalise ni corps ni Authorization. Il transmet des flux bornés/avec timeouts, conserve SSE, refuse toute destination choisie par une requête et tout redirect. Le gateway continue d'authentifier/autoriser chaque requête ; le dashboard reste en lecture seule. Le relais possède une route de sortie par nécessité de publication, les deux services applicatifs restent internes. Aucun réseau worker n'est ouvert.

Coût : un conteneur de contrôle supplémentaire et une surface HTTP à tester/revoir ; aucun nouveau stockage, langage, service externe ni dépendance requis a priori. Ce composant ne remplace pas TLS/mTLS cloud, l'identité workload ou les ACL tenant.

**Alternative plus simple :** attacher directement gateway/dashboard à un bridge normal, avec publication loopback et aucun worker sur ce réseau. Cela supprime un composant mais leur donne une sortie réseau ; ce changement de garantie doit être accepté explicitement, pas présenté comme isolement équivalent.

**Alternative de maintien :** conserver la topologie actuelle et déclarer le parcours local Desktop bloqué ; aucune qualification de l'accès depuis le poste n'est possible. Les travaux Rust et les essais standalone restent indépendants.

Statut : **ACCEPTED** par le mainteneur le 29 octobre 2026 (« Relais Rust séparé : conserver les services internes »), implémenté et relu. Accès loopback, ports, routes IPv4 inspectées, rôles/auth, SSE/reconnexion et smoke worker ont été vérifiés sur la pile QA Docker Desktop 4.97.0/Engine29.9.2 macOS ARM64. Les constats de revue sur délais, progression des flux et santé des deux destinations ont été corrigés et revalidés. Voir `VALIDATION.md` pour le candidat et la portée ; les autres moteurs/plateformes, le cloud et le relais métier inter-workers restent non qualifiés.

## 29 octobre 2026 — Préparer l'autorité durable des workers

Décisions de conception de l'orchestrateur dans les frontières validées ; **registre, quotas et ledger non encore implémentés**. La gateway et la base SQLite de chaque tenant restent l'autorité durable. Aucun nouveau service, stockage ou langage n'est introduit. La première qualification vise un hôte de confiance ; le multi-hôte exige un fencing réellement appliqué au lancement, pas une lease SQL déclarée suffisante.

Une commande métier correspond à une instance worker terminale. Le plan et l'identité de tentative sont stables avant création. Une admission versionnée lie tout le spec d'exécution à une nouvelle décision serveur, avec validation centrale du profil, du réseau, de l'image, des ressources et du timeout. Le hash des demandes historiques n'est pas modifié silencieusement et un ancien `allow` ne devient pas implicitement un droit de lancement. La migration du schéma et la concordance registre/audit doivent être vérifiées sans réécrire les événements anciens.

Réservation et quota sont engagés avant création/préparation ; l'émission `start` est consommée irréversiblement. Une réponse perdue ou un replay n'accorde jamais une seconde émission. L'état incertain conserve sa capacité ; aucune TTL ne libère un worker potentiellement actif. L'annulation avant lancement doit interdire tout claim ultérieur ; un start déjà consommé exige réconciliation avec la même autorité et instance runtime.

Le futur ledger mesure uniquement l'intervalle de processus `StartedAt` → `FinishedAt` et les allocations CPU/RAM réellement inspectées, avec unités entières exactes, source et `billable=false`. Il ne mesure ni préparation, ni CPU consommé, ni prix. Une observation manquante, un restart ou une divergence de ressources n'est pas remplacé par zéro. Transition terminale, mesure, libération et audit constituent une transaction unique. Ces choix orientent l'implémentation ; leurs garanties restent à prouver sur les vrais runtimes.

## 29 octobre 2026 — Présentation partagée et reprise des opérations

Le dashboard conserve le mode viewer fixe pour l'installation locale. Le mode explicite `--shared-tenants` accepte les viewers du gateway, sans credential de tenant monté dans le dashboard. Une lecture d'identité bornée précède chaque requête relayée ; le rôle doit être `viewer`, y compris en mode fixe. Le credential authentifié sélectionne toujours la base. Le proxy conserve sa destination fixe, sa liste de lectures et son refus des mutations ; aucune identité administrateur inter-clients n'est ajoutée. Ce comportement reste dans la frontière de présentation validée.

La reprise ne remet jamais un claim de start consommé à disposition. Deux transitions étroites récupèrent la préparation avant tout create, ou enregistrent une instance exactement inspectée après create dont l'accusé a été perdu. Elles gardent les identités, révisions, réservations et claims antérieurs ; l'audit rejoué vérifie leurs deltas exacts. Le caller possède le verrou de tentative, vérifie tenant/origine, autorité liée, image/configuration/labels et manifeste de copie immuables. Un helper n'est récupérable que terminal réussi et validé ; aucun réimport ni second create n'est déduit d'un accusé manquant. Une incertitude après claim reste à réconcilier. Les tests de fixtures n'établissent pas les effets d'un moteur réel.

Le timeout de l'appelant ne suffit pas à arrêter un worker après mort du broker. Ce besoin reste P1 ouvert et exige un mécanisme Rust de supervision/réconciliation dans le périmètre de contrôle ; ni une lease SQL ni un quota conservé ne clôturent cette obligation. La restauration d'anciens claims et le fencing runtime restent également des exigences de produit ouvertes.

## 29 octobre 2026 — Séparation Jev et frontières de capture

La clé Jev doit différer de toutes les identités runner/viewer, à l'initialisation, au startup et à l'assemblage de GatewayState en bibliothèque. Une collision refuse l'assemblage ou toute autorisation selon le constructeur compatible ; elle ne supprime jamais silencieusement la politique Jev. La clé normalisée comparée est celle utilisée par le client.

Le masquage d'une capture tronquée intervient sur ses octets originaux avant UTF8 lossy et clipping : union des occurrences et suffixes littéraux connus, recherche KMP et marquage linéaires par secret, fusion des dictionnaires privés au dernier moment. Les JSONL complets restent décodés puis masqués ; la ligne finale incomplète est omise et déclarée comme limite. Les erreurs du moteur gardent une capture typée dont Display/Debug sont opaques, avec un rendu explicite protégé dans le broker. Les marqueurs Podman, y compris avant la fin du bootstrap, ne deviennent pas des diagnostics publics bruts. Cette règle ne constitue pas une DLP contre tous les fragments/encodages produits volontairement par un worker.

## 29 octobre 2026 — Référence visuelle demandée par le mainteneur

L'IHM de contrôle prend [Nothin’](https://www.noth.in/?ref=siteinspire) comme inspiration autant que possible. [AGENTS.md](../../AGENTS.md) et [docs/ui.md](../ui.md) précisent l'adaptation à la supervision : hiérarchie typographique, base noir/blanc, respiration, accents maîtrisés et densité lisible. La revue garde les états réels, thèmes, accessibilité et mouvement réduit comme critères d'acceptation. Aucune nouvelle apparence n'est déclarée livrée par l'ajout de cette consigne.

## 29 octobre 2026 — Invocation de confiance du moteur, politique2

Le programme moteur est une dépendance du contrôle, pas une commande choisie par le projet ou le worker. Supprimer la recherche PATH sur tous les parcours, y compris préflight, doctor/build/compose, helpers et reprise. La fabrique utilise des emplacements système connus, validés sans exécution ; une installation personnalisée passe par un chemin absolu explicitement fourni par le contrôle. Les liens d'installation sont résolus vers une cible admise ; un programme dans le projet importé est refusé. Fichier régulier exécutable, propriétaire root/utilisateur de contrôle, absence d'écriture non approuvée et identité/contenu sont vérifiés avant spawn. Les limites d'ACL et de substitution par un administrateur d'installation restent explicites et ne sont pas fermées par la seule canonicalisation.

L'invocation privée porte une version, l'entrée approuvée, le chemin canonique et l'identité/SHA256 du fichier, le cwd et l'environnement reconstruit. L'environnement du processus n'est pas copié : HOME vient du compte OS, les chemins de configuration standards sont explicites, le PATH des helpers est limité aux répertoires système contrôlés, sans segment relatif/projet. Les sélecteurs ou loaders ambiants ne pilotent pas une reprise. `--runtime-program` constitue une entrée explicite du contrôle, pas un mécanisme d'API worker ni une exception réservée aux tests.

La revue du premier patch a montré qu'une vérification de pathname suivie de son ouverture par `exec` ne lie pas ces deux opérations. Le prototype Darwin indépendant démontre la différence : après substitution d'un parent, le pathname absolu exécute le remplaçant, tandis qu'un descripteur du répertoire final suivi de `fchdir` et de l'exécution de `./nom` conserve le programme approuvé. La correction ancre ce répertoire final, exige fichier et répertoire appartenant à root ou au contrôle sans écriture groupe/autres et refuse les ACL étendues non qualifiées. Le cwd de l'enfant devient ce répertoire de CLI, toujours hors projet ; les chemins source/build/Compose restent absolus. Aucune confiance implicite au groupe `admin` macOS n'est ajoutée. La lecture de vérification du programme est bornée. Implémentation et preuves ciblées sont conservées au [gel261](evidence/2026-10-29/trusted-invocation/README.md) ; elles ne clôturent ni les courses globales des fichiers de configuration ni les dépendances/plugins chargés par la CLI depuis le compte de contrôle, ni les déplacements de vrais arbres par un administrateur du namespace.

L'identité du moteur/workload et l'identité du client CLI restent distinctes : le fingerprint existant des handles conserve l'autorité moteur ; un fingerprint d'invocation séparé est imposé avant chaque effet. Les nouvelles liaisons enregistrent l'invocation et refusent sa substitution. Une ancienne liaison sans cette preuve reste consultable sans moteur ; son adoption exige une option opérateur explicite, une vérification en lecture seule de la même autorité puis audit durable et checkpoint avant effet. Aucune adoption ne réarme un claim, ne recrée un worker ni ne change son tenant. Un nouveau run peut utiliser une nouvelle autorité logique liée à l'invocation approuvée en conservant les anciennes données.

Les fixtures Rust passent par une entrée absolue explicite et des métadonnées privées de fixture ; elles ne dépendent plus d'un détournement PATH ou d'un environnement arbitraire transmis au sous-processus. Préserver Docker Desktop/Homebrew, Docker/Podman Linux et le Podman local/VM Unix prévu par l'adaptateur ; aucune prise en charge SSH/TCP n'est ajoutée. La migration des checkpoints, les opérations contrôlées et les tests réels sont des critères de ce chantier, pas une qualification déjà acquise. La supervision de durée et le durcissement global des fichiers SQLite/credentials demeurent des chantiers obligatoires distincts.

## 30 octobre 2026 — Namespace SQLite privé et propriété des descripteurs

Conserver SQLite par tenant et ses VFS standards, sans nouveau service. Le parent dédié700 et sa chaîne de descripteurs protègent le namespace contre un autre UID ordinaire ; main et sidecars présents sont600/UID/lienunique/ACLadmise. Ne pas garder un FD brut du main en parallèle de SQLite : sa fermeture peut annuler des locks POSIX de l'autre connexion du même processus, défaut reproduit. Vérifier noms/métadonnées et `HAS_MOVED` obligatoire ; toute divergence latchée refuse l'action. Un verrou distinct par parent sérialise l'initialisation, attente bornée ; le consumer backup utilise le même garde.

Limiter le basename main à ASCII, parents Unicode admis. Une normalisation Unicode approximative serait insuffisante sur les filesystems qui replient certains caractères vers les noms réservés ; le préfixe de lock et les suffixes SQLite sont réservés sans distinction de casse ASCII. Refuser une ancienne base non conforme avec procédure offline explicite, sans renommer, réparer ou supprimer. L'image initialise/data700 pour volumes neufs ; un volume existant exige une maintenance consciente après arrêt et sauvegarde cohérente. Cette politique ne couvre pas le même UID, root ou administrateur du namespace/stockage et ne fournit pas de handoff VFS atomique contre eux.

Le [gel327](evidence/2026-10-30/sqlite-storage/README.md) conserve source, RED/GREEN, deux revues, tests macOS/Linux limités et maintenance QA avec audit591 inchangé. La restauration des claims et la qualification globale demeurent ouvertes.

## 30 octobre 2026 — Journal moteur et compatibilité du preset

Décision d'implémentation dans l'adaptateur existant : imposer `none` plutôt que dépendre du driver/rétention du daemon pour les sorties brutes d'un worker. Les nouvelles créations sont inspectées avant le start. Preset `fixed_sandbox_v2` et fingerprint privév2 lient cette obligation sans modifier les hashes v1. Les anciens claims ne sont jamais réarmés ; un premier start v1 est refusé, les anciens workers déjà partis restent observables et arrêtables. L'API d'admission v1 explicite reste compatible avec le contrôle de confiance ; la garantie exige le nouveau broker et le preset inspecté, pas seulement une admission déclarée. Mise à jour coordonnée des composants, aucune migration de données. [Preuves et limites](evidence/2026-10-30/engine-logs-v2/README.md).

## 30 octobre 2026 — Terminal local dans le broker, implémentation en cours

Étendre le broker Rust existant par un pont PTY borné, sans service ou socket supplémentaire dans les workers. L'utilisateur demande les vrais CLI Codex/Claude ; `exec`/`-p` ne qualifient pas ce parcours. Mode interactif explicite lié à la demande/approbation et à un preset versionné ; captures/transcripts désactivés, filtre terminal et masquage streaming avant affichage, restauration de l'état terminal. Les JSON/hashes batch historiques gardent exactement leur forme. Un serveur ancien doit refuser le nouveau contrat sans effet, aucune dégradation silencieuse.

Le [design préparatoire](evidence/2026-10-30/interactive-cli/design.md) proposait `StdinOnce=false` pour un réattachement durable. Le [probe Docker réel](evidence/2026-10-30/interactive-cli/docker-flags.md) a **réfuté l'hypothèse de flags** : CLI29.2.1 donne true même avec attaches stdout/stderr explicites. La [source officielle de cette version](https://github.com/docker/cli/blob/v29.2.1/cli/command/container/opts.go) impose AttachStdin avec interactive puis StdinOnce quand les deux sont vrais. Décision pour le premier lot de transport : exiger le profil réellement produit par chaque moteur (Dockertrue ; Podmanfalse reste non qualifié sur moteur réel), traiter toute perte du transport par arrêt ciblé/inspection et ne promettre aucun détachement durable. Aucun accès direct nouveau à l'API socket pour contourner ce résultat.

Le réattachement TTY après claim consommé reste une exigence ouverte, refusée explicitement tant qu'elle n'est pas implémentée et prouvée ; les chemins existants observation/arrêt restent disponibles, sans second start. La supervision autonome après SIGKILL et les limites après panne restent des obligations distinctes. Cette décision autorise l'implémentation du transport dans l'architecture actuelle ; elle ne déclare pas la TUI livrée ni qualifiée.

### Corrections démontrées pendant la qualification du transport

Darwin vide la queue au dernier close du slave et révoque le terminal contrôlant à la sortie de son leader. Le client moteur conserve donc sa session isolée **sans** terminal de contrôle ; ses trois fd restent de vrais TTY. Un keeper explicite garde la queue jusqu'à lecture non bloquante EAGAIN après fin du client, puis ferme et exige EOF/EIO réel sous les bornes du transport. SIGWINCH est transmis explicitement au PID encore possédé avant drain/réap. Les copies Stdio cachées du Command sont fermées. Aucun nouveau service de supervision n'est créé par ce mécanisme.

L'alias `/dev/tty` Darwin n'est pas enregistrable dans kqueue. Le broker l'utilise pour attester session/foreground, puis ouvre séparément un vrai device depuis les streams standard avec O_NOFOLLOW, O_NOCTTY, NONBLOCK et CLOEXEC. Identité dev/inode/rdev, session et foreground sont revérifiés ; les flags du stdin partagé restent inchangés. Des streams tous réduits à l'alias sans device identifiable sont refusés avant admission, sans repli silencieux. Le helper public suppose un runtime Tokio I/O actif, comme documenté ; un Handle courant seul ne garantit pas ce prérequis d'embedding.

Les [preuves](evidence/2026-10-30/interactive-cli/README.md) conservent les FAIL de développement et les régressions avant les deux PASS Docker génériques. Le driver Rust des tests garde le terminal physique pendant vérification et avance par poll borné ; son ancienne attente bloquée n'est pas présentée comme réussite. Les clients Codex/Claude et les autres moteurs/plateformes conservent leurs propres gates.

## 3 novembre — capacité d'audit protégée et admission SSE

Conserver la chaîne SQLite par tenant et le schéma5. Les budgets de reçus
humains sont reconstruits depuis cette chaîne, avec une projection du seul
préfixe committé ; changement de contexte, credential, connexion ou processus
ne remet pas l'usage à zéro. Des classes privées choisies par les ports Rust
réservent de la capacité au contrôle et à la maintenance d'identité. Un kind
ou JSON fourni par un client ne sélectionne aucune classe privilégiée.

Les seuils explicites sont une configuration opérateur, avec défauts dérivés
et empreinte visibles ; ils ne constituent pas un nouvel historique durable
des politiques. Le [guide EN](../setup/identity/README.md#audit-budgets-and-stream-capacity)
et le [guide FR](../setup/identity/README.fr.md#budgets-daudit-et-capacité-des-flux)
fixent paramètres, réserves finies et reprise sans purge fictive.

L'admission SSE distincte borne les Bodies par principal/tenant et garde ses
permis jusqu'au drop, y compris après erreur/EOF. Elle n'occupe aucun permis
d'I/O Store pendant le transport. Un timer qui restituerait les permis avant
destruction du Body est écarté : le nombre d'objets admis pourrait croître
malgré les compteurs. Cette décision ne garantit pas l'éviction des clients
non pollés ou la borne de tous les sockets HTTP. Sources et preuves du lot F
sont dans [AUDIT_FOLLOWUP.md](AUDIT_FOLLOWUP.md) et [VALIDATION.md](VALIDATION.md).

## 6 novembre — capacité humaine Workers et réservation du schéma10

Décision Root pour ce lot : `read_worker_registry` est une capacité administrative explicite des métadonnées d’infrastructure du tenant authentifié, distincte des droits ressources et brokers. Attribution/réactivation réservée au contrôle de confiance/hors ligne ; OIDC ajoute son plafond sur claims vérifiés. Aucun compte ou mapping existant n’est promu.

Root a réservé le schéma10 après examen en lecture seule de `src/audit.rs`, `src/audit`, des coutures broker/runner et contrats D5/Kubernetes au ref `0b09d96c0dbf977ccb4f95fafe9ba650d5d730f7`, ainsi que des worktrees protégés enforcer-full3 (`974afc9`) et broker-supervision (`f46a23e`) : aucune attribution/implémentation10 n’a été identifiée dans ces coutures. Le dossier runner/broker était absent de l’ancien worktree examiné. Cette vérification de réservation n’est pas une qualification des autres branches ; D5/Kubernetes réservent leurs versions suivantes sur l’état intégré réel.

Migration9→10 explicite avec sauvegarde neuve vérifiée, mêmes tables/index, marqueur chaîné fermé `control.identity.workers_access.genesis` et nouveau reçu `control.identity.workers.access`. La lecture réunit revalidation du scope, projection bornée et audit dans une transaction ; elle partage F1 tenant/principal puis réauthentifie avant publication. Anciennes versions conservées ; consommateurs/protocole/CLI sont appariés pour reconnaître explicitement10 seulement après validation du marqueur, sans version ouverte, activation ni réattribution historique.

Le GET humain `/api/v1/human/workers` ne publie jamais `WorkerV1`/`LaunchSpecV1` bruts. Whitelist,256Kio, curseur worker séparé avec compteur de nonce contextuel commun, traversée1000pages/16Mio/300s maximum. Les associations d’autorité restent historiques, sans preuve du broker physique exécutant ; une session déclarée ne prouve pas un propriétaire. Le frontend retire page/détail/curseur après refus ou changement d’identité/droits ; aucun SSE/credential technique implicite.

La vue personnelle reste un écart obligatoire ouvert, dépendant d’une chaîne authentifiée initiateur→demande→délégation→admission/worker. Cette verticale administrative ne ferme ni le parcours personnel/cloud complet, les transports distants, la capacité100 ni un gate de qualification runtime. Les résultats exécutés demeurent attachés aux gels datés de validation ; cette décision ne les invente pas.

Complément de compatibilité du même lot : les quatre UUID de faits workers et le curseur Workers suivent le contrat canonique historique, y compris nil, sans modifier les contrats d’identités broker/credentials/contexte. La projection distingue par date `known|absent|unknown`, conserve l’UTC et les nanosecondes interprétables et affiche explicitement une valeur inconnue au lieu de rendre tout le registre indisponible. Les bornes temporelles demeurent celles des champs historiques : début crédible positif, observed_at RFC3339 sans nouvelle borne d’epoch, fin RFC3339 connue même à epoch0 ; aucune durée ou fin réelle n’en est déduite. Le code de sortie humain devient une chaîne i64 décimale canonique, validée par BigInt côté front et affichée exactement. WorkerV1/Observe, persistence, schéma10, permissions et budgets F1 ne changent pas pour ces corrections de projection.

Le format de restitution UTC reste dans le domaine RFC3339 à année sur quatre chiffres et vérifie le même instant et les nanosecondes par aller-retour. Une source `observed_at` obligatoire RFC3339 valide mais non représentable dans ce domaine devient null/unknown ; une source brute invalide reste refusée comme erreur de stockage. Le statut absent reste interdit pour cette source obligatoire. Cette correction ne modifie aucun contrat d’observation historique.

## 17 novembre 2026 — D7, propriétaires d’arrêt et budget de récupération

Le mainteneur autorise l’option A de la proposition D7 R2 relue : code Rust et
tests logiciels locaux de propriétaires d’arrêt réellement installés avant
acquittement, avec snapshot immuable et ressources propres à chaque exécution
acceptée. Cet accord ne couvre aucune action sur un moteur ou une infrastructure
cloud et ne constitue pas une validation du correctif.

La récupération utilise un budget explicite distinct du plafond historique des
gardiens. Un budget de récupération non nul réserve une capacité de rattrapage
avant les admissions permanentes ; cette capacité ne peut pas être empruntée à
un propriétaire déjà accepté. Le diagnostic distingue découverte, tentative et
couverture effective. Un surplus reste `RecoveryFenced/Incomplete`, sans faux
acquittement, nouvelle autorité de démarrage ou libération de quota.

La prévention réserve le propriétaire natif avant le RPC d’armement et conserve
identité, échéance et ressources lors d’une réponse ambiguë. Le fence natif doit
également interdire une publication Full tardive. Les garanties existantes ne
sont pas remplacées par un catalogue paginé ou un simple permis de sémaphore.
Le [registre run-2](AUDIT_RUN_2_20261110.md) conserve reproduction, état courant
et limites ; les preuves du nouveau code restent à produire.

## 15 novembre 2026 — créer et intervenir depuis le dashboard

Le mainteneur autorise création de session et courte consigne sur une session existante, en un seul lot de développement, une branche et un worktree. Ce sont des cibles produit obligatoires et non des fonctions déclarées disponibles. [Contrat EN](SESSION_CONTROL.md), [contrat FR](SESSION_CONTROL.fr.md) et [vues](../ui.md#créer-et-intervenir-sur-une-session--cible-autorisée-le-15-novembre-2026) portent les exigences.

Direction retenue : catalogue de cibles autorisées, préparation held sans démarrage puis commit idempotent d’une intention vérifiée ; mutations humaines scoped avec LaunchSession/SendSessionMessage et ACL explicites, grant nominatif réellement créé, audit avant action. Consignes via nouveau mode conversation officiel lié au worker/tentative/epoch exacts ; anciens batch/TTY incompatibles explicites. Conserver réseau None et egress Rust approuvé ; aucune conversion de token humain en runner, de metadata en autorité ou de texte en approbation. Les profils/migrations fermés évoluent explicitement avec l’intégrateur.

Claude reçoit le code et les guides EN/FR ; Codex conserve contrats partagés, tests pertinents avec Luna, revues, composition, intégration, push et cycle de vie du worktree. Pas de nouvelle campagne fournisseur ou runtime par Claude. Les dépendances Source17/identité/egress ne disparaissent pas : elles doivent être raccordées réellement et restent des écarts tant que les preuves manquent.

## 21 novembre 2026 — périmètre de la V1 et répartition des responsabilités d'infrastructure

Décisions du mainteneur recueillies par Claude, coordinateur de la V1, le 21 novembre 2026 entre 16 h 35 et 16 h 50 CET.

- **Périmètre maintenu.** Le contrôle des sorties réseau P1 (G05), Kubernetes (G11), le lancement initié et attribué à un humain, le pilotage de session et les vues d'administration à 360° (G04/G08) restent dans le périmètre de la V1. La publication attend leur qualification. Le choix « Kubernetes dans le périmètre » autorise sur le cluster Docker Desktop local les mutations de recette (namespace, NetworkPolicy, ServiceAccount/Role, PVC) et l'installation d'un pilote CSI. Aucun cluster distant n'est concerné.
- **Version.** Le tag de la V1 est `v0.0.1`, cohérent avec les versions Cargo, frontend et lock actuelles.
- **Canal privé de signalement.** GitHub Security Advisories du dépôt, utilisable par les mainteneurs dès maintenant, avec une procédure documentée et testée. Le signalement privé GitHub ouvert aux tiers sera activé au passage public, décidé séparément.
- **Linux x86_64.** Les recettes réelles Docker et Podman de Linux x86_64 s'exécutent sur des runners GitHub hébergés `ubuntu` x86_64, au moyen d'un workflow manuel. Le dépôt privé consomme des minutes Actions facturées.
- **Capacité à 100 workers (G10).** Dérogation tracée pour la V1. La V1 est qualifiée avec la recette locale de trois à cinq workers réels et le contrôle à 100 réservations. La charge réelle de 100 workers actifs est publiée comme limite ouverte, sans infrastructure dimensionnée disponible.
- **Abonnements fournisseurs (G07).** Claude prépare les recettes et prévols sur le SHA final. Le mainteneur joue les connexions officielles par abonnement et les TTY fournisseurs. Claude rattache leurs reçus au gate.
- **Infrastructure du client.** L'IdP (Keycloak ou autre), le serveur MySQL distant, la PKI et l'infrastructure cloud sont exploités par le client. ai-guard livre et qualifie son intégration côté client : client OIDC public PKCE S256, connecteur MySQL avec mot de passe et TLS ou mTLS, validation de configuration, refus explicites et documentation. Les recettes utilisent des fixtures locales jetables : Keycloak DEMO, conteneur MySQL avec CA autosignée dédiée. Haute disponibilité, sauvegarde, restauration et administration de ces services relèvent de l'exploitant et ne sont pas qualifiées par le projet. La consigne du mainteneur est d'éviter toute complexité d'infrastructure superflue.

## 22 novembre 2026 — Mode MySQL owned 14 et 15

Le mainteneur a retenu le profil MySQL owned pour la V1 le 22 novembre.
L'origine lie l'UUID du serveur, la base canonique, le namespace et une
tête de chaîne vérifiée. Le verrou consultatif `GET_LOCK` est détenu sur
une connexion SQL dédiée. La barrière d'epoch reste inchangée. Les
formats 14 et 15 reposent sur le DDL et les marqueurs vérifiés. La
sauvegarde relève de l'opérateur et l'intégration exige une revue de
sûreté indépendante.

Le verrou ne contraint pas un écrivain extérieur à ai-guard. La
vérification de la chaîne et de ses projections doit détecter une
divergence. Le lot `owned-auth` porte l'admission des écritures
humaines et l'authentification des brokers. Le prévol actif vérifie
le socle d'audit Legacy sous verrou, puis ferme sa connexion.
La préparation des cibles et la compatibilité avec les anciens lecteurs
ont été précisées dans la [décision du 25 novembre](#25-novembre-2026--g06-initialisation-mysql-owned-sur-base-neuve).
[Contrat de stockage](ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant)

## 22 novembre 2026 — signalement privé ouvert aux tiers

Le dépôt étant public pour les validations GitHub Actions, le signalement privé de vulnérabilités GitHub est activé pour les tiers (commit `6949a5d0` : `SECURITY.md`, `SECURITY.fr.md` et `RELEASE_CHECKLIST.md` mis à jour, activation alors confirmée par l'API GitHub). Cela complète l'[entrée du 21 novembre](#21-novembre-2026--périmètre-de-la-v1-et-répartition-des-responsabilités-dinfrastructure), qui prévoyait cette activation au passage public. Aucune adresse électronique, prime ni délai de réponse n'est proposé. L'activation est consignée dans `RELEASE_CHECKLIST.md` (confirmation par l'API GitHub le 22 novembre 2026) ; le test du canal, de la réception à la réponse, reste exigé avant publication.

## 24 novembre 2026 — Qualification de capacité G10

Le mainteneur fixe la preuve de capacité V1 à 100 réservations durables pour un même tenant. La recette sur moteur utilise trois workers, A1/A2 chez A et B1 chez B. Le pilote historique à trois workers du même tenant reste une preuve complémentaire.

## 24 novembre 2026 — G08, attribution du worker au broker à l’admission

**Statut proposé, soumis au mainteneur.** Sur `aefc3edf`, le registre associe historiquement un libellé d’autorité à l’identité stable d’un broker. L’incarnation identifie une génération de son enrôlement. Le broker déclare sa présence par heartbeat et le gateway observe sa réception. Le worker porte l’autorité de son lancement, propre à l’opération en Docker minimal. La dernière inspection runtime est un fait daté, avec sa propre autorité. La jointure par libellé laisse inconnue l’incarnation qui a porté l’admission. [Contrat de supervision](../setup/supervision/README.fr.md#corréler)

- **Réutiliser une autorité stable dans le grant et le lancement.** La jointure existante sait déjà afficher ce lien historique lorsque les identifiants coïncident. Elle peut aussi le découvrir après l’exécution. L’incarnation qui a porté l’admission reste inconnue et imposer ce libellé au profil Docker minimal modifierait les liaisons d’exécution par opération.
- **Lier le broker authentifié à l’admission du worker.** Option recommandée. Elle conserve les autorités runtime et fixe l’incarnation à l’acceptation. L’extension requiert un accord explicite dans les processus et bases tenant existants. Pour une extension de Source17, conserver le format 17, le checkpoint Full et la lecture D3 limitée à `CommittedExact` ou `Unknown`. Démontrer le refus des anciens lecteurs sur la source étendue. [Décision Source17 du 16 novembre](#16-novembre--sous-profil-source17-de-fédération--code-et-tests-locaux-autorisés)

**Surfaces minimales proposées.** Le broker présente l’opération exacte sur le transport de contrôle authentifié. Le gateway tire le tenant, le namespace, le broker et l’incarnation de la preuve vérifiée. Le Store du tenant revalide le grant, le binding et leurs révisions, applique l’autorisation d’exécution et réserve le quota. Dans la même transaction, il audite la liaison de cette identité à l’opération, au worker, à la tentative et à l’autorité runtime. L’admission attribuée exige ce commit avant effet. Une preuve absente ou divergente, ou un audit indisponible, ferme l’admission. Un rejeu exact et autorisé retrouve le reçu, une divergence donne un conflit et une issue indéterminée reste inconnue.

Si la révocation précède l’admission ou le claim dans l’ordre durable, elle le bloque. Après un claim consommé, l’arrêt et la réconciliation suivent leurs contrats et le quota suit les faits durables. Une réadoption vérifiée ajoute au besoin un fait de reprise et conserve l’attribution et le reçu d’origine, le claim consommé et son échéance. Rust revalide le contexte avant de servir la projection. Workers exige `read_worker_registry` en administration et la lecture composée Workers/Brokers exige aussi `read_broker_registry`. La projection expose admission attribuée, historique, présence et observation moteur. Les anciens faits gardent leur provenance et une attribution absente reste inconnue. Les claims OIDC et la chaîne de preuve de l’initiateur humain suivent leurs contrats actuels. [Contrat des vues](../ui.md#supervision-unifiée-nominative--candidat-du-10-novembre-2026) · [Contrat API](../api.md)

**Preuve attendue.** Avec le vrai gateway et un moteur local, lancer A1 et A2 par deux brokers distincts de A et B1 chez B. Le reçu audité établit l’admission attribuée et l’inspection établit l’état observé de l’instance exacte. Corréler les deux. La lecture nominative d’A réunit A1 et A2 avec leurs incarnations d’admission, celle de B restitue B1 seul et les contextes croisés sont refusés. Vérifier les refus pour un broker ou une incarnation substitués, une preuve absente ou révoquée et un audit indisponible. Vérifier le refus du premier claim après une révocation intervenue entre admission et claim. Vérifier séparément qu’après consommation du claim le rejeu et la réadoption préservent le reçu et l’échéance d’origine, le claim consommé et le quota tant que les faits durables exigent sa retenue. La vue garde la couverture partielle et l’inventaire runtime inconnu. [Écart de qualification](PRODUCTION_READINESS.md)

## 25 novembre 2026 — G06, initialisation MySQL owned sur base neuve

Le mainteneur fixe l’installation initiale de MySQL owned V1 sur une
base dédiée vierge, créée par l’opérateur. La préparation installe
directement le format owned 14 ou 15 sélectionné. Les conversions des
schémas de développement antérieurs et les transferts des données
qu’ils contiennent sont hors du périmètre de livraison. L’opérateur
peut recréer ses propres bases de développement. Lors d’un passage de
SQLite à une base centrale, il prend en charge le transfert de ses
données s’il souhaite les conserver.

Le préparateur vérifie que la base ne contient aucun objet utilisateur
avant le premier DDL, sauf si le format exact est déjà installé et
vérifiable intégralement. Une préparation interrompue ou incomplète
ferme l’admission et exige une intervention explicite de l’opérateur.
Le gateway ouvre la cible configurée après vérification de son format,
de son origine, de son tenant et de l’état durable. L’ouverture de la
cible doit rester fermée aux anciens binaires. La liaison UUID serveur,
base, namespace et tête vérifiée, le verrou sur connexion dédiée et
la barrière d’epoch restent requis.

La recette utilise des bases jetables séparées. Elle vérifie
l’installation directe des formats 14 et 15, le refus d’une cible
non vierge ou partiellement initialisée, le refus par l’ancien gateway
et l’absence de modification d’une base refusée. Les opérations
destructives sur les bases de preuve relèvent de leur procédure de
clôture. [Contrat de stockage](ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant)

## 25 novembre 2026 — G05/E3, libération du fournisseur par le broker

**Décision V1.** Le mainteneur a délégué le choix parmi quatre options.
La revue indépendante GPT-6.2 Astra, effort maximal, sur `e0ef5899`
retient la **libération par le broker**. Le broker qui possède le
canal de la tentative possède aussi le droit exclusif de soumettre
le signal. Le gardien conserve sa mission d’arrêt et son échéance.

**État produit.** Pour `broker_proxy_v1`, le broker fait acquitter
`Running` après inspection du conteneur et préparation du canal du
bootstrap retenu. Le CLI et le dashboard distinguent le conteneur
inspecté, le bootstrap retenu, le signal soumis ou sa livraison
inconnue, et le démarrage observé du fournisseur. Chaque observation
porte sa source et sa date. Un STOP central en transit apparaît
comme demandé jusqu’à son application. [Contrat des états](../ui.md)

**Ordre durable.** L’échange d’ouverture versionné restitue une
disposition déterminée par la transaction du Store au moment de
l’insertion ou du rejeu. Seul l’ACK d’une ouverture neuve reçu
par l’appel d’origine encore vivant peut alimenter la garde de
libération, après `Running` acquitté. Le reçu historique sert à
l’audit et à la réconciliation. Le broker inscrit une intention
durable sur la révision attendue avant de soumettre le signal.
L’intention lie le tenant authentifié, la session, le worker, la
tentative, l’autorité, la génération, le canal, l’époque et
l’incarnation du conteneur, dont CID, `StartedAt`, `RestartCount`
et l’empreinte de confinement.

**Arbitrage STOP.** La soumission effective est synchrone et bornée
sous la même garde que l’invalidation de génération. À ce point,
le broker vérifie le canal exclusif vivant, l’autorité courante,
l’incarnation et l’échéance native d’origine. STOP appliqué avant
la soumission impose zéro signal, même après l’intention durable.
Si la soumission est déjà passée, STOP arrête et réconcilie le même
conteneur. Une tentative admet au plus une soumission, toutes
générations confondues.

**Reprise.** La perte de l’ACK d’ouverture avant l’intention implique
zéro signal et un commit d’ouverture à rapprocher. Après crash avec
intention durable, la livraison reste inconnue si elle manque de
preuve. La reprise réconcilie le même conteneur, conserve le quota
pendant l’incertitude et garde l’échéance initiale, avec zéro
réémission. Les preuves excluent credentials, cookies et en-têtes
bruts selon le contrat egress. [Séquence de référence](EGRESS_CONTROL.md)

**Comparaison.** L’état central dédié donnerait à `Running` un
sens fournisseur plus précis au prix d’une évolution de la machine
d’états, des API et de leurs consommateurs. Un permis dédié du
gateway ajouterait un échange et une reprise de permis, avec la
même garde finale requise. Confier le signal au gardien demanderait
un transfert exclusif du droit d’écriture et une évolution de son
IPC et de sa reprise, aujourd’hui centrée sur STOP.

**Acceptation.** Au point de composition réel, tenir l’ACK après le
commit du Store et compter les signaux sur un récepteur inerte.
Vérifier zéro avant l’ACK, puis un après ACK neuf et intention
durable. Intercaler STOP ou une invalidation de génération entre
intention et soumission et vérifier zéro. Vérifier séparément perte
d’ACK, crash avant et après soumission, preuve rejouée, incarnation
divergente et échéance atteinte. L’oracle exige zéro réémission et
la restitution de l’inconnue lorsque la livraison manque de preuve.
Cette décision lance le raccordement et les tests locaux isolés.
[Proposition et oracle E3](G05_E3_BOOTSTRAP_PROPOSAL.md)

## 25 novembre 2026 — G05/E3, preuve d’autorité de l’ouverture en mode owned

**Proposition soumise au mainteneur.** Sur `118d5efb`, le Store owned
peut rapprocher la tentative, le worker, le claim et les faits Arm.
L’ouverture doit aussi établir l’incarnation du broker responsable
de cette tentative. Le digest E3 V1 engage par ailleurs le compteur
local d’invalidation que le gardien et le broker utilisent pour STOP.
Le claim consommé, l’incarnation enrôlée et ce compteur ont des
sources distinctes. [Contrat egress](EGRESS_CONTROL.md#6-contrats-et-ordre-des-effets-proposés) · [Sujet workload](../../src/workload.rs)

1. **Fixer l’incarnation à l’admission.** Tirer le tenant, le broker et
   son incarnation du transport authentifié et les auditer avec la
   réservation du worker. L’autorité runtime reste liée à l’opération.
   Le claim consommé fournit ensuite l’identité durable de l’exécution.
   [Proposition G08](#24-novembre-2026--g08-attribution-du-worker-au-broker-à-ladmission)
2. **Fixer les deux identités dans un Arm ou un claim versionné.**
   Le claim rattache l’émetteur, la tentative et le reçu d’Arm exact
   au premier droit d’exécution. L’attribution avant le claim resterait
   ouverte. L’Arm seul établirait une préparation avec l’échéance.
   [Contrats Arm et claim](../../src/control/supervision.rs)
3. **Établir l’autorité à l’ouverture centrale.** La transaction
   pourrait l’inscrire avec le reçu du canal. Sans preuve antérieure
   dans l’admission ou le claim, cette option laisserait la
   première demande fixer le propriétaire qu’elle doit prouver.
4. **Fournir une attestation broker vérifiable.** Une preuve signée
   et liée au claim pourrait engager le compteur local. Elle
   requiert la gestion de la clé, de sa révocation et de sa durée
   de validité par le contrôle. Le heartbeat courant ne remplit pas
   cette fonction. [Checkpoint broker](../../src/broker_registry/checkpoint.rs)

**Option recommandée.** Reprendre l’attribution G08 à l’admission
et utiliser le claim worker consommé pour référencer l’exécution lors
de l’ouverture. Le Store tire l’identité du transport, retrouve le
claim par `worker.attempt.start_operation_id` puis vérifie la chaîne,
les révisions et l’autorité dans la transaction du reçu. Le broker
garde le compteur natif lié à ce même claim et réapplique sa garde de
STOP et son échéance au signal. Un contrôle central de la valeur
numérique de ce compteur demanderait une preuve native distincte.
La génération du credential worker suit son propre contrat.
La séquence E3 de libération par le broker reste applicable.

**Acceptation.** Exercer les formats 14 et 15 avec l’ancien bearer
après rotation, une incarnation courante étrangère à la tentative et
un claim divergent. Les trois refus gardent la tête d’audit intacte.
Retenir les ACK après `Running` et après le commit d’ouverture, puis
compter les signaux. L’intention durable et l’ACK frais exact doivent
précéder l’unique signal. Un rejeu ou une invalidation native avant
soumission donne zéro signal. Rapprocher les coupures avant et après
soumission, préserver l’échéance et restituer la livraison inconnue
lorsque la preuve manque. Les routes Legacy gardent leur refus en
mode owned.

## 25 novembre 2026 — G04, persistance de la préparation nominative

**Proposition soumise au mainteneur.** Le contrat du 15 novembre exige
une préparation durable avant lancement. La parité G04 décidée le
21 novembre couvre les sources SQLite owned aux formats 14 et 15.
Le candidat autorise déjà
l'opération `SessionLaunchPrepare` dans un contexte personnel doté de
`LaunchSession`. Le donneur Claude `081790aa` crée un grant de session
dans la transaction de préparation. Dans le candidat, le producteur de
grants considère déjà comme connue une session citée dans un événement
antérieur hors de la famille `control.identity`.
[Contrat session](SESSION_CONTROL.fr.md) · [Autorisation](../../src/identity/operations.rs) · [Ressource connue](../../src/audit/identity.rs)

- **Capacité SQLite owned explicitement installée sur 14 et 15, option recommandée.**
  Reprendre le modèle de migration avec marqueur et schéma validés. Une
  table de préparation relie l'opération, l'identité et le contexte à un
  reçu d'audit et aux révisions serveur de la cible. Les anciens lecteurs
  doivent refuser la source étendue. Les profils 14 et 15 dépourvus
  de cette capacité conservent leur contrat actuel.
- **Nouveau format SQLite.** Le numéro rend l'incompatibilité explicite.
  Il impose aussi de migrer les descripteurs de source, les validateurs et
  les recettes de restauration qui travaillent actuellement sur les
  formats 14 et 15.
- **Rejeu du journal seul.** La préparation serait retrouvée à partir
  des événements structurels. Il faudrait établir une recherche bornée
  et le maintien du même reçu après rétention, ainsi qu'une persistance
  métier séparée des contenus.

La préparation auditée emploie son propre identifiant et laisse le
champ d'événement `session_id` vide. La transaction vérifie l'autorité
du Store, le contexte, le catalogue autorisé, les révisions et l'expiration.
La même opération et la même demande rendent le reçu d'origine à un
appelant encore autorisé. Une divergence rend un conflit. La révocation
ferme la lecture et le rejeu. Le lancement engage ensuite l'intention
exacte et crée le grant nominatif par le producteur existant. Réservation,
claim et canal conversationnel suivent leurs contrats respectifs.

La première preuve proposée utilise le vrai routeur et un Store SQLite
owned rouvert, sur chacun des formats 14 et 15. Elle couvre réponse
perdue, rejeu à reçu identique,
conflit de contenu, révocation, audit indisponible et zéro grant,
réservation ou claim pendant Prepare. Vérifier aussi le refus à
l'ouverture avec l'ancien lecteur et la visibilité inchangée des sources
dépourvues de cette capacité.
[Validation de schéma](../../src/audit.rs) · [Contrat de rétention](../../src/audit/retention/classify.rs)

## 25 novembre 2026 — Arbitrages délégués par le goal mainteneur (G04, G06, G09, G11, E3 owned)

Le goal du 25 novembre 2026 délègue explicitement les arbitrages au
coordinateur (« gérer en autonomie les différents sujets et arbitrages »).
Les décisions ci-dessous adoptent les options recommandées des propositions
examinées, avec leurs oracles d'acceptation inchangés. Elles ne ferment aucun
gate : chaque preuve reste à exécuter sur la candidate intégrée.

### G04 — liaison nominative à l'admission et préparation durable

**Décision.** La [proposition d'admission nominative](G04_NAMED_ADMISSION_PROPOSAL.md)
est adoptée : le gateway émet une liaison durable après confirmation humaine
de l'empreinte Prepare ; le broker présente une référence résolue côté serveur,
sans preuve signée autonome ; la transaction d'admission revérifie droits,
appartenance, plafond OIDC, ACL, révocation, empreintes et révisions avant
commit atomique (consommation de liaison, grant nominatif, admission,
réservation, reçu d'audit). Ordre de livraison : Legacy SQLite d'abord,
owned ensuite après adoption explicite par un profil de mutation. Le raccord
appartient au lot Prepare existant. La persistance de la préparation suit
l'option recommandée ci-dessus : capacité SQLite owned explicitement installée
sur les formats 14 et 15, marqueur et schéma validés, anciens lecteurs refusant
la source étendue. Les deux commits Prepare hors ascendance (`3a36d554`,
`f294c786`) doivent être composés et vérifiés avant implémentation.
**Acceptation.** Oracle de la proposition (six cas) sur vrai routeur et Store
rouvert, plus les cas Prepare de l'entrée du 25 novembre (réponse perdue, rejeu
identique, conflit, révocation, audit indisponible, zéro grant/réservation/claim
pendant Prepare, refus ancien lecteur). Premiers oracles SQLite sans fournisseur.

### G06 — remise en service d'une copie SQLite owned

**Décision.** Les conditions de la [proposition de restauration](G06_OWNED_SQLITE_RESTORE_PROPOSAL.md)
sont adoptées pour Store14 et Store15 : identité physique nouvelle vérifiée
sur l'union entière avant publication successorale ; tête d'audit et références
comparées au dernier état durable indépendamment vérifiable ; historique
manquant ou divergent maintient la copie en maintenance ; claims consommés
vérifiés rejouables avec le même reçu ; aucun effet indéterminé réautorisé ;
procédure opérateur explicite et rejouable, interruption reprenable.
**Acceptation.** Clôture originale refusant la copie avant écriture durable ;
cas autorisé rejoignant une tête vérifiée avec activation unique ; copie
antérieure, claim non réconcilié et interruption avant publication restent en
maintenance ; vérification finale par commandes opérateur en recette.

### G09 — diagnostic de réservation Legacy et réconciliation terminale

**Décision.** La [proposition de compatibilité](G09_LEGACY_RESERVATION_DIAGNOSTIC.md)
est adoptée : négociation de la prise en charge du motif avant réservation
pour le même pair IPC authentifié et la même incarnation ; motif fermé porté
sur la réponse de cette tentative ; requête Legacy conservant exactement sa
réponse historique ; aucune renvoi ni repli sur réponse perdue, inconnue ou
incomplète. Le parcours distinct de réconciliation terminale après redémarrage
Legacy est également adopté : réconciliation authentifiée de l'instance détenue
sous admission fermée, observation terminale qualifiée du même moteur rapprochée
du tenant, de la tentative, du CID et du claim durable, transition centrale
rejouable sur la même identité avec audit obligatoire, quota conservé pendant
l'incertitude, retrait attesté après acquittement.
**Acceptation.** Quatre contrôles à motif statique distinct sans réservation ;
deux combinaisons ancien/nouveau avec réponse Legacy exacte ; deux refus
concurrents attribués à leurs tentatives ; perte de réponse sans second envoi.
Pour la réconciliation : perte d'ACK terminal, second rejeu sans allocation
supplémentaire, absence de nouveau démarrage, refus de CID divergent, maintien
du quota si audit indisponible, retrait attesté.

### G11 — port Source17 pour les opérations Kubernetes V2

**Décision.** La [proposition Source17](G11_SOURCE17_KUBERNETES_PROPOSAL.md)
est adoptée : extension du port broker Source17 aux opérations Kubernetes V2
existantes, mêmes requêtes, reçus et règles de rejeu ; identité d'exécution
authentifiée déterminant tenant et incarnation ; revalidation source, grant,
politique et réservation dans une même transaction tenant, projection et audit
avant réponse ; compatibilité format 17 démontrée. Aucune extension du format
ni des capacités durables n'est autorisée par cette décision. Le driver
Kubernetes existant conserve commandes d'effet uniques, observation par UID et
réconciliation ; permis durable avant effet, échéance armée avant levée du
verrou de planification, démarrage réseau coupé.
**Acceptation.** Premier test hors ligne de la proposition (création pod, levée
de verrou, attachement, trame de démarrage par tentative ; quota retenu après
sortie déclarée ; terminal du même UID, reçu durable, retour du quota ; rejeu
sans second démarrage ni seconde libération). Passage sur cluster réel distinct,
identité de broker bornée et stockage RWOP dédié.

### G05/E3 — autorité de l'ouverture en mode owned

**Décision.** L'option recommandée de l'entrée du 25 novembre ci-dessus est
adoptée : attribution G08 à l'admission (tenant, broker et incarnation tirés du
transport authentifié, audités avec la réservation) et claim worker consommé
référencant l'exécution à l'ouverture. Le Store retrouve le claim par
`worker.attempt.start_operation_id`, vérifie chaîne, révisions et autorité dans
la transaction du reçu ; le broker garde le compteur natif lié au même claim et
réapplique garde de STOP et échéance au signal. La séquence E3 de libération par
le broker reste applicable.
**Acceptation.** Formats 14 et 15 : ancien bearer après rotation, incarnation
étrangère, claim divergent — trois refus à tête d'audit intacte ; ACK après
`Running` et après commit d'ouverture ; intention durable et ACK frais exact
avant l'unique signal ; rejeu ou invalidation native avant soumission = zéro
signal ; coupures avant/après soumission, échéance préservée, livraison inconnue
restituée sans preuve ; routes Legacy refusées en mode owned.

### Reste ouvert

L'arbitrage G08 « autorité Podman durable avant présence » n'a pas de
proposition formalisée à ce jour ; une proposition écrite avec oracle est
requise avant décision. La liaison claim/E3 en mode owned est couverte par la
décision E3 ci-dessus.

## 25 novembre 2026 — G06/R2, gel et conservation du worker scellé (arbitrage délégué)

Le goal du 25 novembre délègue les arbitrages. Les deux choix requis par le
ticket R2 (`.scratch/v1-resume/issues/12-g06-retention-r2.md`, base R1 `41cefe09`)
sont tranchés ; aucune qualification n'est fermée par cette décision.

1. **Propriétaire du gel : le Store du tenant.** L'intention de maintenance
   durable du Store gèle les admissions pertinentes et retient les preuves ;
   elle référence les deux têtes (tête d'audit du Store, tête du journal Full
   de la même opération broker). La transaction de sélection revérifie les
   deux têtes et les références d'archives sous ce gel avant commit ; toute
   dérive impose de refaire la sélection. Les Arms, exports et reprises
   tardifs sont refusés avant commit par la comparaison de l'état d'admission
   gelé dans la même transaction sérialisée qui applique révocation et quota
   (même autorità que l'admission nominative G04). Le gardien natif du broker
   conserve sa garde propre ; le gel central ne s'y substitue pas. Preuve
   attendue : refus d'un Arm/export/reprise tardif sous gel, rejeu idempotent
   de la sélection, refus sur perte d'archive, deux têtes concordantes au
   commit et dérive détectée.

2. **Conservation : dossier vérifiable dédié référençant les archives R1.**
   Le worker scellé est conservé dans un dossier dédié qui référence chaque
   archive R1 utile par son manifeste vérifié et ses positions de chaîne,
   sans étendre ni réécrire les archives chaînées R1. La chaîne R1, ses
   archives, ses reçus après perte d'acquittement et sa garde de destination
   privée neuve restent inchangés. Restauration : la relecture des reçus et
   la vérification des manifestes/positions précèdent toute récupération ;
   une archive manquante ou divergente bloque la restauration et laisse la
   sélection incomplète. L'usage non facturable unique et les projections
   historiques restent rejouables depuis l'audit. Chaque backend (SQLite
   local, owned 14/15, MySQL password, MySQL mTLS) produit la même preuve
   depuis son stockage vérifié et se qualifie séparément.

La première tranche reste en lecture seule sur le parcours de maintenance
existant, exercée par la fixture (oracle du ticket : tentative terminale
nettoyée, jeu exact de références ; export en attête après terminal → refus
de sélection avec tête, reçus, quota, projections et registre conservés ;
tête broker incomplète → refus). Le format de publication et les interfaces
de scellement découlent de ces choix ; leur implémentation et leurs tests
restent à livrer. [R1](../../docs/setup/audit-retention/README.fr.md)

## 28 novembre 2026 — G09 Full3, règlement du START après reprise

**Décision adoptée par le mainteneur le 28 novembre.** Le broker reste
l’émetteur unique du START. L’adaptateur moteur sépare la réponse native exacte
de la durée de vie du transport attaché. La preuve lie le CID, l’Arm, le
claim, l’émetteur, la génération et le nonce. Le gardien conserve
l’arrêt de la cible et son échéance d’origine.

La reprise utilise un reçu natif récupérable ou une exclusion
irréversible établie par le même moteur pour cette émission. Une
coupure entre l’acceptation moteur et l’écriture du reçu laisse le
règlement inconnu si la source native ne permet pas de retrouver le
résultat exact. Dans ce cas, garder STOP armé, le claim consommé et le
quota retenu. Les checkpoints V5 existants restent lisibles avec ce
même état inconnu. Un format versionné ne devient utile qu’une fois sa
source de preuve établie.

**Acceptation.** Qualifier Docker et Podman séparément. Maintenir les
arrêts et le quota à travers les coupures avant émission et après
acceptation sans reçu. Prouver, pour un reçu retrouvé, la corrélation
avec le terminal de la même cible, son acquittement central et
l’unicité de l’allocation d’usage. Une tentative redémarrée conserve
son échéance et n’émet aucun nouveau START. La variante d’exclusion
irréversible reste soumise au contrat D5 et à sa preuve par moteur.
[Contrat D5 et complétion Docker](BROKER_SUPERVISION.md#deux-preuves-initiales-fermées)
[Résultat actuel Full3](VALIDATION.md#28-novembre-2026--arrêt-après-redémarrage-full3)

## 28 novembre 2026 — G11, remise de la migration SQLite au superviseur

**Décision adoptée par le mainteneur.** Pour la migration SQLite 15→16,
le gateway draine ses propres usages, établit la fermeture exclusive
des Stores et de l’autorité qu’il détenait, puis exécute la migration
sur demande privée authentifiée du CLI. La fermeture et la migration
sont coordonnées dans le superviseur propriétaire, sur les mêmes
sources et la même génération. Le CLI reçoit les preuves durables.

La transition attend la fin des usages admis et vérifie les règlements
Kubernetes V2 avant sauvegarde et modification du schéma. L’acceptation
exige des refus confirmés pour les références persistantes, les sources
ou générations divergentes et les règlements inachevés. La preuve du
drain logiciel existe. Le port privé authentifié, la fermeture exclusive
et la migration 15→16 restent à intégrer et à qualifier.
[Raccord Source16](G11_SOURCE17_KUBERNETES_PROPOSAL.md#fermeture-du-propriétaire-sqlite-avant-source16)

## 28 novembre 2026 — G11, plafonds E2 des Stores Source16

Le mainteneur délègue le choix de la source des plafonds E2.
La configuration privée du tenant fixe explicitement
`max_open_flows` et `max_retained_flows` pour son Store SQLite.
Ce choix permet d’adapter la capacité au tenant. Le gateway
conserve les bornes du contrat, de 1 à 4 096 flux ouverts et des
flux ouverts à 100 000 flux conservés. La migration exige le
couple complet pour chaque Store de l’union, sans valeur par
défaut ni profil commun. Auth5 garde son traitement distinct.

Le contrôle résout les valeurs depuis les fichiers privés
retenus et les lie à la génération et à l’empreinte versionnée
du plan. Le CLI transmet l’empreinte attendue. Le superviseur,
le writer et la confirmation à la réouverture utilisent les
valeurs du plan accepté. Une configuration qui change ou un
couple absent empêche d’engager la transition.

L’ouverture des installations Store14 et Store15 existantes
conserve son contrat lorsque la configuration omet ces champs.
Le registre garde lisibles les demandes historiques et leur
empreinte initiale. Une acceptation antérieure à la liaison
des plafonds reste consultable et exige une nouvelle demande
liée avant toute migration.
[Plan de migration](G11_SOURCE17_KUBERNETES_PROPOSAL.md#fermeture-du-propriétaire-sqlite-avant-source16)

**Prévol des installations Store15 déjà adoptées.** Ajouter les couples
au fichier privé change l’empreinte que le gateway compare au manifeste
actif. Les commandes existantes adoptent Store13 ou font évoluer Store14
vers Store15 en conservant la configuration antérieure. Elles ne publient
pas de successeur de configuration pour un Store15 déjà adopté.

La proposition opérateur est une maintenance 15→15 de l’union complète,
hors ligne. Elle préserve l’ancien ensemble et prépare en destination
neuve un manifeste et une enveloppe successeurs qui lient la nouvelle
révision de configuration. Le contrôle doit vérifier que seuls les
couples E2 changent, y compris lorsque des champs privés sont omis de la
projection publique. L’ouverture doit contrôler une tête de
configuration durable qui empêche de resélectionner l’ancien ensemble
complet après la bascule. La recette doit prouver ce refus, la reprise
sous le même identifiant et la conservation des préfixes d’audit avant
d’engager la migration 15→16. Ce raccord reste à spécifier et qualifier.
[Résolution du manifeste](../../src/gateway_config/human_sources.rs)

## 28 novembre 2026 — Source15, résultat de nettoyage attribué

**Décision adoptée par le mainteneur.** La reprise d’un nettoyage worker
sur Source15 peut publier un événement d’audit versionné réservé à ce
résultat. Le même commit SQLite engage le résultat, son auteur
technique vérifié, la source, l’incarnation et le binding de contrôle,
ainsi que les projections de la transition.

Le rejeu conserve les événements V1 et le hash d’entrée historique
attendu par le broker. Le hash du nouvel événement engage aussi
l’attribution. La réconciliation du même identifiant et du même résultat
retrouve le reçu retenu. Le lecteur vérifie le binding à la séquence
de l’événement. À partir du premier nouvel événement, les anciens
binaires refusent l’ouverture de cette source. Le chemin de retour
vers un ancien lecteur passe par une sauvegarde antérieure compatible.

L’opération publie un résultat déjà observé. Le chemin moteur et sa
preuve restent distincts. Si l’effet ne peut pas être rapproché d’un
résultat durable, le prévol garde l’obligation ouverte. Le scellement
de cette décision autorise l’implémentation et la recette du format.
[Validation Source16](VALIDATION.md#installation-transactionnelle-phase-durable-et-trames-privées)

**Prévol du producteur Source15.** Le profil privé du broker fournit
l’origine du gateway général. La destination du listener dédié lui
manque. Le broker refuse par ailleurs l’exécution générale sur Store15.
La proposition consiste à épingler une origine dédiée dans le profil
privé et à borner la reprise à la livraison du résultat de nettoyage
déjà journalisé, avec son identifiant et son reçu exacts. Un Store14,
une origine absente ou une portée divergente conservent l’obligation
ouverte. Le port du serveur et la validation du producteur restent
deux étapes distinctes.

## 14 décembre 2026 — OPUS-028, clé client relayée et recyclage du seau anonyme

Derrière `Traefik → ingress → dashboard → gateway` en Kubernetes homelab, tous les navigateurs partageaient le même pair TCP (le Pod `dashboard`) comme clé du seau anonyme OIDC (`ANONYMOUS_BUCKET_SLOTS = 28`, `pkce_ttl = 300 s`), permettant un verrouillage `429 capacity_exhausted` de 5 minutes pour tous les tenants après 28 `POST /auth/oidc/start` abandonnés (reprise de la recommandation « Rate-limiting par IP amont » de [AUDIT_RUN_3_20261130.md](AUDIT_RUN_3_20261130.md)).

Arbitrages actés :
- **D1 (recyclage FIFO intra-seau)** : un seau anonyme saturé recycle son propre plus ancien start non vérifié au lieu de renvoyer `429` ; aucun autre seau ni aucune session ou livraison en cours n'est déplacé.
- **D2 (clé client relayée opaque)** : en-tête `x-aiguard-client-key` (32 hex SHA-256 tronqué, /64 pour IPv6, retiré à l'entrée par `ingress` et jamais cru sans drapeau opérateur explicite) propagé sur la chaîne `ingress --trusted-forwarder <CIDR>` (dernier saut `X-Forwarded-For` de Traefik uniquement) → `dashboard --trust-ingress-client-key` (protégé par la NetworkPolicy `ai-guard-dashboard-internal`) → `gateway --oidc-trust-relay-client-key`.
- **D3 (risque résiduel)** : les clients derrière un même NAT d'entreprise partagent encore un seau ; le recyclage FIFO supprime le verrouillage de 300 s, la borne de débit (4/s) et la capacité globale restent applicables.
- **D4 (ordre de déploiement)** : les drapeaux C5 ne sont déployés qu'après une image contenant C1–C4 ; au retour arrière, retirer les manifests C5 avant l'image.
- **D5 (Compose)** : les trois drapeaux restent désactivés par défaut en Compose.
