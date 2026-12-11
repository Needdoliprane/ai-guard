# ai-guard — Exemples et Scénarios Exécutables

[Français](README.fr.md) · [English](README.md) · [Guide de démarrage 5 min](../docs/quickstart.md)

Chaque scénario dans `examples/scenarios/` est autonome, non destructif, sans secret et exécutable en **1 commande `make`**.

## Scénarios utilisateur (`examples/scenarios/`)

| # | Scénario | Lancer en 1 commande | Ce que vous allez voir |
|---|---|---|---|
| 01 | [Premier démarrage & découverte](scenarios/01-quickstart-first-run/README.md) | `make example-quickstart` (ou `make demo`) | Santé Gateway/Dashboard, refus `401` sans jeton, simulation action autorisée vs refusée/SSRF, `verify-audit` cryptographique |
| 02 | [Politique Egress & blocage SSRF](scenarios/02-egress-policy-and-ssrf/README.md) | `make example-egress` | Liste blanche (`api.github.com:443`), blocage fail-closed SSRF (`169.254.169.254`) et IP privée (`10.0.0.1`) |
| 03 | [Worker confiné & export sécurisé](scenarios/03-broker-confined-worker-and-export/README.md) | `make example-broker-export` | Copie isolée (`network=none`), inspection des diffs, export vers un dossier neuf sans toucher au projet source |
| 04 | [Session longue persistante & kill-switch](scenarios/04-persistent-session-and-killswitch/README.md) | `make example-persistent-session` | Conteneur persistant multi-étapes, checkpoint SHA-256, détachement/réattachement, révocation instantanée |
| 05 | [SSO OIDC & isolation multi-tenants](scenarios/05-sso-oidc-multi-tenant/README.md) | `make example-sso` | Découverte OIDC + PKCE `S256` (`ovtp-ops` ou Keycloak DEMO) et séparation Admin/User & Entreprise A/B |
| 06 | [Unleash GuardPort v1.1 (mTLS + HMAC)](scenarios/06-unleash-guardport-mtls/README.md) | `make example-guardport-unleash` | Mode 3 GuardPort v1.1 live : mTLS + HMAC RFC 8785 JCS, `allow`, `deny`, `require_approval` et révocation |
| 07 | [Kubernetes local & Mode 2 AIFM](scenarios/07-kubernetes-local-and-aifm/README.md) | `make example-k8s-aifm` | `agentsandbox kubernetes doctor --check-permissions` (`--max-concurrent-attach 100`), validation Kustomize et Mode 2 AIFM |

## Exemples techniques Rust (`examples/*.rs`)

Ces exemples Cargo servent aux recettes d'ingénierie et sont vérifiés par `cargo test --examples` :

- `examples/mysql_storage_probe.rs` — Sonde MySQL 8.4 TLS/mTLS (voir [tests/e2e/mysql/README.fr.md](../tests/e2e/mysql/README.fr.md)).
- `examples/supervision_stack.rs` — Harnais de supervision multi-brokers pour les tests d'intégration.
- `examples/third_party_notices.rs` — Générateur/vérificateur des licences permissives et notices tierces.
