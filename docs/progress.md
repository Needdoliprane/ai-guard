# Suivi de réalisation

Le produit demandé est complet, local-first et cloud, dans l'architecture validée par le mainteneur. Le découpage historique MVP/V2 ne définit plus le périmètre. La qualification production n'est pas acquise.

## Sources courantes

| Information | Source faisant autorité |
|---|---|
| Mandat, qualité produit et règles communes | [AGENTS.md](../AGENTS.md), [PROMPT_PRODUCTION.md](../PROMPT_PRODUCTION.md), [HANDOFF.md](../HANDOFF.md) |
| Architecture imposée | [ARCHITECTURE_CONTRACT.md](engineering/ARCHITECTURE_CONTRACT.md) |
| Fonctions et écarts du checkout | [CURRENT_STATE.md](engineering/CURRENT_STATE.md) |
| Commandes exécutées et résultats constatés | [VALIDATION.md](engineering/VALIDATION.md) |
| Ordre et acceptation des lots | [IMPLEMENTATION_PLAN.md](engineering/IMPLEMENTATION_PLAN.md) |
| Conditions de qualification et publication | [PRODUCTION_READINESS.md](engineering/PRODUCTION_READINESS.md), [RELEASE_CHECKLIST.md](engineering/RELEASE_CHECKLIST.md) |

Le présent index ne duplique pas les compteurs ou statuts volatils. Toute correction et sa revue doivent être intégrées et vérifiées avant d'apparaître comme acquises dans les preuves courantes. Un compte rendu de sous-agent ne remplace pas cette vérification.

## Référence historique du 29 octobre 2026

Le premier état décrivait une CLI/broker Rust, un gateway, un dashboard TypeScript servi par Rust, deux stacks Docker/Podman, un audit SQLite, une politique et des parseurs fournisseurs sur fixtures. Il indiquait des tests logiciels réussis dans son environnement, sans moteur ni session cloud réelle. Les résultats originaux sont conservés dans [validation.md](validation.md).

Ces observations datées ne qualifient pas le checkout actuel, les restrictions runtime, le scénario multi-client à trois workers, la capacité 100, Kubernetes ou une release. Les descriptions historiques « implémenté et testé » doivent être lues avec le périmètre exact du rapport, pas comme une acceptation de toutes les exigences.

## Règle de suivi

Après chaque lot : relier le besoin au code, aux erreurs traitées, aux tests pertinents, à la revue et aux procédures mises à jour. Conserver les écarts ouverts et leurs dépendances précises. Séparer `PASS`, `FAIL`, `BLOCKED`, `NOT_RUN` et `NOT_APPLICABLE` justifié. La compilation, une capture sur fixtures ou un test ignoré ne ferment aucun gate runtime.

### 11 décembre 2026 — Mandat 06

C2/C3, rendus des overlays validés par les deux serveurs Kubernetes. Le test structurel passe, deux tests de la même suite échouent encore. Les six tests JCS et le test de format NDJSON passent sur `9d257f3c`. La négociation avec Unleash et la décision humaine restent à démontrer. Déploiements bloqués sur les prérequis de stockage, d’isolation et de configuration. Voir le [journal du lot](../HANDOFF.md#mandat-06--interconnexion-des-overlays-dev-et-qa).

C5 C, les règles de l’espace persistant ciblent désormais GuardPort sur 8443 et le relais de l’espace sur `engine-v1` sur 8447. Le test Rust ciblé passe après correction. Les deux serveurs acceptent les règles en simulation. Seul le socle DEV a changé, sans démarrer de worker. Le backend du mandat 61, le client, le relais et le parcours connecté restent à qualifier ensemble.
