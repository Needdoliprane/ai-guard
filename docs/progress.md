# Suivi de réalisation

Le produit demandé est complet, local-first et cloud, dans l'architecture validée par le mainteneur. Le découpage historique MVP/V2 ne définit plus le périmètre. La qualification production n'est pas acquise.

## Sources courantes

14 décembre 2026 · [Mandat 58](../HANDOFF.md), branche `feat/m58-e2e-v3-workspaces-videos` issue de `origin/dev@b291b3d70`. Campagne E2E « Boucle Complète Front↔Backend↔Front », Workspaces Hybrides (`B1..B6`), chasse active aux frictions UI/UX (`UX-01`..`UX-06`, `ux-friction-log.md`) et Studio Cinéma v6 : 6 correctifs UX/harnais `RED → GREEN` (Workspaces Unleash Persistants above-the-fold dans `SessionsView.tsx`, libellés d'approbation GuardPort humanisés dans `human-display.ts`, compteurs `(N)` + `aria-pressed` + cibles tactiles `28 px` sur les 4 filtres Workspace, espace insécable `24 h` en modale Egress, `0` squelette `.ag-skeleton` sur Demo `34`, nettoyage `ws-rh`→`RH` / `ws-rd`→`R&D`), 3 nouvelles vidéos 1080p (`42` config egress 16 règles 100 % manuelle + quotas + OIDC `groups`/`affectation` + pureté OSS ; `43` boucle 6 étapes Éphémères & Persistants RH/R&D sur 2 sessions + F5 ; `44` Kill-Switch chirurgical double session Proxy UI HTTP/WebSocket live `PISTE-GUARD-04` B coupé `1008`/`403` vs D vivant `200 OK` + 3 checkpoints + parité MySQL + Store15), **`53/53` MP4 1080p `ffprobe` PASS** (`48` démos + `5` Reels, `106` SRT + `106` VTT, `9/9` comparateurs Avant/Après, matrice v3 `F01..F27 × B1..B6`, `253/253` sondes, `192/192` vues géométriques, `0` secret), E2E live **`20/20` PASS** (`01..17` + `AUD-GUARD-008`), Rust (`fmt`, Clippy deux profils, `dashboard_guide_links`, M54 `5/5`, MySQL parité `1/1`) & Front (`461/468` PASS, `0` fail, `build`, `typecheck:e2e`) PASS ; tampon V1 non accordé.

14 décembre 2026 · [Mandat 57](../HANDOFF.md), intégré dans `origin/dev@b291b3d70` (PR #5, CI NAS verte, branche et worktree supprimés). Campagne E2E réelle et Studio Cinéma v5 étendus aux nouveautés Mandats 54 & 56 : 5 correctifs produit/harnais `RED → GREEN` (visibilité Journal admin GuardPort v1.1 `LEFT JOIN` scopé dans `src/audit/human*`, zéro jargon façade & badges historique approbations, garde race condition `<dialog>` / `Cmd+K` dans `Dialog.tsx`, épinglage TLS multi-proxy `:18444`/`:18446`, fraîcheur politique démo `12`), `17` specs E2E live (`20/20` PASS incluant `AUD-GUARD-008`), `45` démos 1080p Quadruple-Oracle + `5` Reels Cinéma (`50/50` MP4 `ffprobe` PASS, `100` SRT + `100` VTT, `7` paires Avant/Après, matrice `F01..F24`, `85/85` contrôles, `237/237` sondes, `0` secret). Gates locaux Rust (`fmt`, Clippy deux profils, `dashboard_guide_links` `1/1`, `human_recent_events` `11/11`, `mandate_54_data_workspaces_scoping` `5/5`) et Front (`461/468` PASS, `0` fail, `7` skipped, `build` & `typecheck:e2e`) PASS ; tampon V1 non accordé.

14 décembre 2026 · [Mandat 54](../HANDOFF.md), intégré dans `origin/dev@74640ca83` (PR #4, branche et worktree supprimés). Scoping `data_workspace_id` (`ovpt.workspaces.v1`) sur Mode 2 Éphémère & Persistant (SQLite + parité MySQL), Proxy UI Zero-Trust (liaison HMAC ticket + en-tête signé `X-AIGuard-Data-Workspace-Id`), Kill-Switch scopé `(tenant_id, data_workspace_id)` audit-avant-effet, GuardPort v1.1 + chaîne d'audit + `ovtp-logging` NDJSON, quotas par workspace, OIDC `workspace_claim_paths` (`groups`/`affectation`) et Dashboard `front/` (mode local épuré, badges/filtres/Kill-Switch en mode Entreprise/Mode 2). Tests Rust M54 `5/5`, MySQL parité `1/1`, Front `461/468` (`0` fail, `7` skipped), Playwright Approvals E2E `1/1`, `fmt` et Clippy deux profils PASS. CI NAS et qualification DEV/QA/Scout en attente ; tampon V1 non accordé.

13 décembre 2026 · [Mandat 38](../HANDOFF.md), branche privée rebasée sur `bf686860`. Contrôles unitaires des reçus, du cycle de vie des workspaces, des états du panneau éphémère et de la fin des flux du proxy. Les essais sur moteurs et navigateurs réels, l’acceptation et l’intégration relèvent de Neon. Tampon V1 non accordé.

| Information | Source faisant autorité |
|---|---|
| Mandat, qualité produit et règles communes | [AGENTS.md](../AGENTS.md), [PROMPT_PRODUCTION.md](../PROMPT_PRODUCTION.md), [HANDOFF.md](../HANDOFF.md) |
| Lots en cours, remises et qualifications restantes | [WORK_TRACKING.md](engineering/WORK_TRACKING.md) |
| Architecture imposée | [ARCHITECTURE_CONTRACT.md](engineering/ARCHITECTURE_CONTRACT.md) |
| Fonctions et écarts du checkout | [CURRENT_STATE.md](engineering/CURRENT_STATE.md) |
| Commandes exécutées et résultats constatés | [VALIDATION.md](engineering/VALIDATION.md) |
| Politique de conservation des archives datées (`HYP-GRD-021`) | [evidence/README.md](engineering/evidence/README.md) |
| Ordre et acceptation des lots | [IMPLEMENTATION_PLAN.md](engineering/IMPLEMENTATION_PLAN.md) |
| Conditions de qualification et publication | [PRODUCTION_READINESS.md](engineering/PRODUCTION_READINESS.md), [RELEASE_CHECKLIST.md](engineering/RELEASE_CHECKLIST.md) |

Le présent index ne duplique pas les compteurs ou statuts volatils. Toute correction et sa revue doivent être intégrées et vérifiées avant d'apparaître comme acquises dans les preuves courantes. Un compte rendu de sous-agent ne remplace pas cette vérification.

## Référence historique du 29 octobre 2026

Le premier état décrivait une CLI/broker Rust, un gateway, un dashboard TypeScript servi par Rust, deux stacks Docker/Podman, un audit SQLite, une politique et des parseurs fournisseurs sur fixtures. Il indiquait des tests logiciels réussis dans son environnement, sans moteur ni session cloud réelle. Les résultats originaux sont conservés dans [validation.md](validation.md).

Ces observations datées ne qualifient pas le checkout actuel, les restrictions runtime, le scénario multi-client à trois workers, la capacité 100, Kubernetes ou une release. Les descriptions historiques « implémenté et testé » doivent être lues avec le périmètre exact du rapport, pas comme une acceptation de toutes les exigences.

## Règle de suivi

Après chaque lot : relier le besoin au code, aux erreurs traitées, aux tests pertinents, à la revue et aux procédures mises à jour. Conserver les écarts ouverts et leurs dépendances précises. Séparer `PASS`, `FAIL`, `BLOCKED`, `NOT_RUN` et `NOT_APPLICABLE` justifié. La compilation, une capture sur fixtures ou un test ignoré ne ferment aucun gate runtime.

### 11 décembre 2026 — Mandat 06

C2/C3, les trois tests des manifestes passent sur APFS avec gestion des propriétaires. Deux cas Mode 2 vérifient la configuration et la suspension puis la reprise avec SQLite réel et Kubernetes simulé. Les deux serveurs Kubernetes acceptent les rendus des overlays en simulation. Le déploiement nécessite encore le stockage, l’isolation du runtime et les configurations privées.

GuardPort négocie `unleash.guard.v1.1` en mTLS local. Les treize vecteurs JCS/HMAC v2 passent. Le client de recette avec l’option de `d38f9356` accepte la clé active identifiée par `kid`. Avec le daemon Unleash et le gateway réels, la base enregistre un dispatch après accord de l’API opérateur et aucun après refus ou sans décision. Ces trois cas automatisés ne qualifient ni la décision manuelle ni les clusters. Le correctif des tests Unleash reste à intégrer. Voir le [journal du lot](../HANDOFF.md#mandat-06--interconnexion-des-overlays-dev-et-qa).

C3, la navigation HTML conserve le chemin de l’espace après échange du ticket. Le test ciblé passe après reproduction du défaut. En local, le routeur AI-Guard a servi l’index et ses 14 ressources via `unleash web serve`, avec des empreintes identiques au build. Le provisionnement était simulé. Les appels du renderer, la validation de l’identité signée et le parcours sur Pod restent à vérifier.

C5 C, les règles de l’espace persistant ciblent désormais GuardPort sur 8443 et le relais de l’espace sur `engine-v1` sur 8447. Le test Rust ciblé passe après correction. Les deux serveurs acceptent les règles en simulation. Seul le socle DEV a changé, sans démarrer de worker. Le backend du mandat 61, le client, le relais et le parcours connecté restent à qualifier ensemble.
