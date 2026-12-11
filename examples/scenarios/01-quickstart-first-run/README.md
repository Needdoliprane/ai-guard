# 01 — Premier démarrage, découverte & vérification d'audit

## Ce que vous allez voir
1. Contrôle de santé du **Gateway** et du **Dashboard** (`/healthz`).
2. Preuve fail-closed : un appel sans jeton est immédiatement refusé (`HTTP 401`).
3. Authentification nominative avec votre jeton local `0600` (jamais affiché en clair) et lecture de votre contexte actif.
4. Simulation en lecture seule de deux décisions :
   - **Action autorisée** : lecture de `/workspace/README.md` (`allow`),
   - **Action refusée / SSRF bloqué** : accès à `/etc/shadow` et à la métadonnée cloud `169.254.169.254:80` (`deny` / erreur bloquante).
5. Vérification cryptographique de la chaîne d'audit SQLite via `agentsandbox verify-audit` (`valid=true`).

## Prérequis
- Avoir lancé la pile locale : `make quickstart` (ou `make up-native` / `make up`).

## Lancer en 1 commande
```sh
make demo
# ou équivalent :
make example-quickstart
```

## Ce qui se passe sous le capot
- Le script appelle uniquement l'API HTTP du Gateway (`GET /healthz`, `GET /api/v1/human/identity`, `POST /api/v1/human/policy/simulate`) et la CLI Rust `agentsandbox verify-audit`.
- Toute décision de simulation produit un reçu d'audit durable sans modifier votre politique active (`dry-run` pur).
- Le jeton opérateur est lu depuis son fichier `0600` hors dépôt, transmis à `curl` par son entrée standard et n'apparaît ni dans les arguments, ni dans l'environnement des processus, ni dans la sortie.

## Aller plus loin
- Ouvrir le Dashboard : `http://127.0.0.1:4000`
- Tester le filtrage réseau Egress : [02 — Politique Egress & SSRF](../02-egress-policy-and-ssrf/README.md) (`make example-egress`)
- Lire le guide complet : [docs/quickstart.md](../../../docs/quickstart.md)
