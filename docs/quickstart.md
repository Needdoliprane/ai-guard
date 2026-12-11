# Guide de démarrage rapide (5 minutes)

[Français](quickstart.md) · [English](quickstart.en.md) · [Accueil](../README.fr.md) · [7 Scénarios](../examples/README.fr.md)

Ce guide vous amène du `git clone` jusqu'à votre première session vérifiée par chaîne d'audit cryptographique en **moins de 5 minutes**, sur **macOS (Apple Silicon / Intel)** comme sur **Linux (x86_64 / ARM64)**.

---

## Étape 1 — Cloner et diagnostiquer votre poste (30 s)

```sh
git clone https://github.com/Needdoliprane/ai-guard.git
cd ai-guard
make doctor
```

**Sortie attendue :**
```text
=== ai-guard doctor — Diagnostic de votre poste ===
  [OK]   Rust      : rustc 1.99.1 (...)
  [OK]   Node/npm  : v22.x / npm 10.x
  [OK]   OpenSSL 3 : OpenSSL 3.x (...)
  [OK]   Docker    : Docker version ... (daemon actif, ALLOW_ROOTFUL=1)
  [OK]   Port Dashboard 4000 : libre
  [OK]   Port Gateway   8787 : libre
  [OK]   Config    : ~/.ai-guard-dev (mode 0700)

[OK] Poste prêt. Prochaine commande recommandée : make quickstart
```

> **Note macOS :** `make` détecte automatiquement Docker Desktop (`ALLOW_ROOTFUL=1`), OpenSSL 3 Homebrew et les montages réseau/SMB (`CARGO_TARGET_DIR=/tmp/ai-guard-target`). Aucun flag caché à deviner.

---

## Étape 2 — Lancer la pile locale + smoke test (2–3 min)

```sh
make quickstart
```

*(Si vos ports `4000` ou `8787` sont déjà utilisés par une autre application, passez simplement `make quickstart DASHBOARD_PORT=14009 GATEWAY_PORT=18789`.)*

Ce que fait `make quickstart` automatiquement :
1. Vérifie les prérequis (`make doctor`) et les ports (`check-ports`).
2. Initialise un répertoire privé `0700` hors dépôt (`~/.ai-guard-dev`) avec votre opérateur nominatif local et une base SQLite Store15 neuve.
3. Démarre le **Gateway Rust** et le **Dashboard OVPT**.
4. Attend `/healthz` puis exécute un smoke test cryptographique (`agentsandbox verify-audit`).
5. Affiche l'encadré de connexion (URL + chemin `0600` du jeton — **jamais affiché en clair**).

![Vue d'ensemble du Dashboard OVPT](evidence/v2-ux-2026-12-09/01-local-compose-overview-desktop.png)

Pour vous connecter dans le navigateur :
1. Ouvrez `http://127.0.0.1:4000` (ou le `DASHBOARD_PORT` choisi).
2. Affichez votre jeton dans votre terminal local :
   ```sh
   cat ~/.ai-guard-dev/native-sqlite/native/closure/initial-operator/credential
   # (ou ~/.ai-guard-dev/docker-sqlite/native-local/credential en mode Docker)
   ```
3. Collez-le dans **Jeton d'accès personnel**.

---

## Étape 3 — Lancer la démonstration guidée (10 s)

```sh
make demo
```

Vous allez voir en direct :
- `[1/5]` Santé Gateway & Dashboard (`OK`)
- `[2/5]` Appel sans jeton refusé (`HTTP 401`) + connexion nominative
- `[3/5]` Simulation d'une action **autorisée** (`/workspace/README.md` -> `ALLOW`)
- `[4/5]` Simulation d'actions **refusées** (`/etc/shadow` et SSRF `169.254.169.254:80` -> `BLOQUÉ`)
- `[5/5]` Vérification de la chaîne d'audit SQLite (`valid=true`)

![Assistant Egress & simulation anti-SSRF](evidence/v2-ux-2026-12-09/02-egress-wizard-simulate-ai-desktop.png)

---

## Étape 4 — Valider et explorer les autres scénarios

```sh
make test-quick    # Exige le gateway et le dashboard, puis exécute le scénario 01 et vérifie l’audit
make examples      # Liste les 7 scénarios exécutables (Egress, Worker, Session, SSO, GuardPort, K8s)
make status        # Tableau clair de toutes les piles actives
make logs          # Logs lisibles (ou make logs SERVICE=gateway)
make down          # Arrêt propre (conserve vos données et votre audit)
```

---

## Si ça coince (Top 10 des problèmes fréquents)

| # | Symptôme | Solution immédiate |
|---|---|---|
| 1 | `Port 4000 (ou 8787) déjà occupé` | `make down` ou `make quickstart DASHBOARD_PORT=14009 GATEWAY_PORT=18789` |
| 2 | `Le daemon Docker ne répond pas` | Ouvrez Docker Desktop, ou démarrez sans conteneur avec `make up-native` |
| 3 | `ALLOW_ROOTFUL` demandé sur macOS | Auto-activé par `Makefile` ; en CLI manuelle ajoutez `--allow-rootful-runtime` |
| 4 | `os error 45` lors de `cargo build` sur volume externe/SMB | Utilisez `make` (auto-redirection) ou `CARGO_TARGET_DIR=/tmp/ai-guard-target` |
| 5 | `LibreSSL` incompatible avec `-noenc` sur macOS | `brew install openssl@3` (`make` le détecte automatiquement dans `/opt/homebrew/opt/openssl@3/bin/openssl`) |
| 6 | `control ancestor permits group/other modification` | Le dossier de config doit être en `0700` : `chmod 0700 ~/.ai-guard-dev` |
| 7 | `make reset` refuse de tourner | Vérifiez l’attribution des [conteneurs jetables](#conteneurs-jetables) et les deux variables de démarrage. |
| 8 | Erreur certificat CA dans le navigateur (mode SSO HTTPS) | Importez la CA publique `ca.crt` dans le trousseau/navigateur — jamais de désactivation TLS |
| 9 | `verify-audit` échoue après arrêt brutal | Vérifiez que le gateway cible tourne (`make status`) et pointe sur le bon `GATEWAY_PORT` |
| 10 | Vous hésitez entre natif, Docker, Podman, MySQL ou K8s | Consultez [guides/choosing-your-deployment.md](guides/choosing-your-deployment.md) |

Voir la FAQ complète : **[docs/guides/troubleshooting.md](guides/troubleshooting.md)** et le **[Glossaire](guides/glossary.md)**.

## Conteneurs jetables

Pour une nouvelle pile Docker SQLite de développement, choisissez un nom de projet inutilisé commençant par `aig-reset-`. Depuis la racine du dépôt sur un volume local respectant les permissions, lancez une seule fois la commande suivante.

```sh
export AIGUARD_CONFIG="$(pwd -P)/.claude/resettable-docker"
export STACK_DOCKER_SQLITE=aig-reset-local
make docker-local-sqlite RESETTABLE_DOCKER=1
```

Avec ces mêmes variables, `make reset CONFIRM=1` vérifie le marqueur du dépôt et les labels de chaque conteneur avant de les arrêter puis de les retirer. Les volumes, données et configurations sont conservés. Réutilisez `make docker-local-sqlite` sans l’option d’initialisation pour redémarrer. Une autre installation ou un marqueur absent entraîne un refus.
