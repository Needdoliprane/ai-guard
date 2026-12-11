# ai-guard — Exemples et Scénarios Exécutables

[Français](README.fr.md) · [English](README.md) · [Guide de démarrage 5 min](../docs/quickstart.md)

`make examples` affiche les sept commandes. Vérifiez les prérequis de chaque guide avant de lancer un scénario. Les scénarios 05 et 07 renvoient `NOT_RUN` et un code non nul si les services ou fichiers requis sont absents.

## Scénarios utilisateur (`examples/scenarios/`)

| # | Scénario | Lancer en 1 commande | Ce que vous allez voir |
|---|---|---|---|
| 01 | [Premier démarrage & découverte](scenarios/01-quickstart-first-run/README.md) | `make example-quickstart` (ou `make demo`) | Santé Gateway/Dashboard, refus `401` sans jeton, simulation action autorisée vs refusée/SSRF, `verify-audit` cryptographique |
| 02 | [Politique Egress & blocage SSRF](scenarios/02-egress-policy-and-ssrf/README.md) | `make example-egress` | Liste blanche (`api.github.com:443`), blocage fail-closed SSRF (`169.254.169.254`) et IP privée (`10.0.0.1`) |
| 03 | [Copie de travail et export](scenarios/03-broker-confined-worker-and-export/README.md) | `make example-broker-export` | Exécuter la fixture en conteneur avec `network=none`, examiner l’export et comparer l’empreinte du fichier source `hello.txt`. Le broker n’intervient pas. |
| 04 | [Session longue persistante & kill-switch](scenarios/04-persistent-session-and-killswitch/README.md) | `make example-persistent-session` | Conteneur persistant multi-étapes, checkpoint SHA-256, détachement/réattachement, révocation instantanée |
| 05 | [Découverte OIDC](scenarios/05-sso-oidc-multi-tenant/README.md) | `make example-sso` | Vérifier l’issuer, l’annonce de PKCE `S256` et les refus sans authentification. La connexion et l’isolation des tenants restent à tester. |
| 06 | [Unleash GuardPort v1.1 (mTLS + HMAC)](scenarios/06-unleash-guardport-mtls/README.md) | `make example-guardport-unleash` | Mode 3 GuardPort v1.1 live : mTLS + HMAC RFC 8785 JCS, `allow`, `deny`, `require_approval` et révocation |
| 07 | [Précontrôles Kubernetes](scenarios/07-kubernetes-local-and-aifm/README.md) | `make example-k8s-aifm` | Rendre deux overlays Kustomize, lire le JSON AIFM et exécuter `agentsandbox kubernetes doctor --check-permissions`. Aucun Pod n’est lancé. |

## Exemples techniques Rust (`examples/*.rs`)

Ces exemples Cargo servent aux recettes d'ingénierie et sont vérifiés par `cargo test --examples` :

- `examples/mysql_storage_probe.rs` — Sonde MySQL 8.4 TLS/mTLS (voir [tests/e2e/mysql/README.fr.md](../tests/e2e/mysql/README.fr.md)).
- `examples/supervision_stack.rs` — Harnais de supervision multi-brokers pour les tests d'intégration.
- `examples/third_party_notices.rs` — Générateur/vérificateur des licences permissives et notices tierces.
