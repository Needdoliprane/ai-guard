# ai-guard — Exemples et Scénarios Exécutables

[Français](README.fr.md) · [English](README.md) · [Guide de démarrage 5 min](../docs/quickstart.md)

Chaque scénario dans `examples/scenarios/` est autonome, non destructif, sans secret et exécutable en **1 commande `make`**.

## Scénarios utilisateur (`examples/scenarios/`)

| # | Scénario | Lancer en 1 commande | Portée effectivement vérifiée & limite explicite |
|---|---|---|---|
| 01 | [Premier démarrage & découverte](scenarios/01-quickstart-first-run/README.md) | `make example-quickstart` (ou `make demo`) | Fumée plan de contrôle : `/healthz`, refus `401` sans jeton, deux simulations de politique (`allow`/`deny`/SSRF) et `verify-audit` cryptographique (aucun worker lancé ; auth via `curl -K -` stdin) |
| 02 | [Politique Egress & blocage SSRF](scenarios/02-egress-policy-and-ssrf/README.md) | `make example-egress` | Simulateur de politique : liste blanche (`api.github.com:443`), refus SSRF (`169.254.169.254`) / RFC1918 (`10.0.0.1`) / loopback et refus hôte inconnu (simulation seule, pas de paquet worker live) |
| 03 | [Worker confiné & export sécurisé](scenarios/03-broker-confined-worker-and-export/README.md) | `make example-broker-export` | Démonstration directe moteur conteneur (`network=none`, copie, diff et export vers dossier neuf) ; l'export médié complet par broker est vérifié dans `owned_broker_egress_providers_e2e` |
| 04 | [Session longue persistante & kill-switch](scenarios/04-persistent-session-and-killswitch/README.md) | `make example-persistent-session` | Parcours CLI vérifiant les deux codes de sortie, le reçu de checkpoint 64 hex, détachement/réattachement et refus exacts de la CLI après révocation (concurrence et absence d'orphelin prouvées dans `persistent_session`) |
| 05 | [Découverte OIDC & refus sans jeton](scenarios/05-sso-oidc-multi-tenant/README.md) | `make example-sso` | Contrôle d'issuer exact, annonce PKCE `S256` et refus `401` sans jeton (sortie `NOT_RUN` si fournisseur/gateway absent ; login navigateur et RBAC multi-tenants prouvés dans `browser_oidc_native_live.mjs`) |
| 06 | [Unleash GuardPort v1.1 (mTLS + HMAC)](scenarios/06-unleash-guardport-mtls/README.md) | `make example-guardport-unleash` | Appels Mode 3 GuardPort v1.1 mTLS live (`allow`, `deny`, révocation `SUBJECT_REVOKED`, auth `curl -K -` stdin) ; la vérification complète des octets JCS/HMAC et l'approbation humaine Phase 2 sont prouvées dans `guard_v1_integration` |
| 07 | [Précontrôles Kubernetes & exemple AIFM](scenarios/07-kubernetes-local-and-aifm/README.md) | `make example-k8s-aifm` | Rendus Kustomize DEV/QA hors ligne + lecture JSON AIFM + `kubernetes doctor --check-permissions` sur fichiers privés préparés (sortie `NOT_RUN` si absents ; aucune extraction kubeconfig ; aucun Pod lancé) |

## Exemples techniques Rust (`examples/*.rs`)

Ces exemples Cargo servent aux recettes d'ingénierie et sont vérifiés par `cargo test --examples` :

- `examples/mysql_storage_probe.rs` — Sonde MySQL 8.4 TLS/mTLS (voir [tests/e2e/mysql/README.fr.md](../tests/e2e/mysql/README.fr.md)).
- `examples/supervision_stack.rs` — Harnais de supervision multi-brokers pour les tests d'intégration.
- `examples/third_party_notices.rs` — Générateur/vérificateur des licences permissives et notices tierces.
