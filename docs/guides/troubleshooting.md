# Dépannage (FAQ orientée symptômes)

[Guide 5 min](../quickstart.md) · [Choisir son déploiement](choosing-your-deployment.md) · [Glossaire](glossary.md)

Avant toute manipulation, lancez **`make doctor`** : il diagnostique en quelques secondes les causes les plus courantes.

---

## 1. « Le port 4000 ou 8787 est déjà occupé »
- **Cause :** une autre pile locale (ou une autre application comme un serveur Node/Vite) écoute déjà sur le port.
- **Solution :**
  ```sh
  # Soit arrêter une ancienne pile ai-guard :
  make down
  # Soit choisir d'autres ports libres :
  make quickstart GATEWAY_PORT=18789 DASHBOARD_PORT=14009
  ```

## 2. « `ALLOW_ROOTFUL=1` requis » sur macOS Docker Desktop
- **Cause :** par sécurité, `agentsandbox` exige un moteur rootless par défaut ; or Docker Desktop sur macOS s'exécute en mode rootful dans sa VM.
- **Solution :** `Makefile` active automatiquement `ALLOW_ROOTFUL=1` sur macOS. Si vous appelez la CLI directement, ajoutez `--allow-rootful-runtime`.

## 3. « `os error 45` (Operation not supported) » lors de `cargo build` sur macOS
- **Cause :** le dépôt se trouve sur un montage réseau/SMB (ex. `/Volumes/...`) qui ne supporte pas certains verrous `flock` de Cargo dans `./target`.
- **Solution :** `Makefile` détecte les volumes SMB et redirige automatiquement `CARGO_TARGET_DIR=/tmp/ai-guard-target`. Pour vos commandes `cargo` directes :
  ```sh
  CARGO_TARGET_DIR=/tmp/ai-guard-target cargo test --locked --offline
  ```

## 4. « `openssl req: unknown option -noenc` » sur macOS
- **Cause :** `/usr/bin/openssl` sur macOS est **LibreSSL 3.3**, qui ne connaît pas l'option `-noenc` d'OpenSSL 3.
- **Solution :**
  ```sh
  brew install openssl@3
  ```
  `Makefile` utilise alors automatiquement `/opt/homebrew/opt/openssl@3/bin/openssl` (ou passez `OPENSSL_BIN=...`).

## 5. Erreur bind-mount Docker / SMB (`mkdir /host_mnt/...: file exists`)
- **Cause :** certains bind-mounts hôte sur un partage SMB macOS échouent sous Docker Desktop.
- **Solution :** privilégiez les **volumes Docker nommés** (utilisés par défaut par `deploy/docker/compose.yaml`, `deploy/local-ai/compose.tls-volumes.yaml` et `ovtp_ops_public_ca`), ou placez `AIGUARD_CONFIG` sur le disque local APFS (`~/.ai-guard-dev`, valeur par défaut).

## 6. « `control ancestor permits group/other modification` » ou mode `2700`
- **Cause :** `ai-guard` refuse fail-closed tout répertoire de contrôle ou parent modifiable par le groupe/autres (et le bit `setgid` `2700` posé par `fsGroup` sur un PVC Kubernetes).
- **Solution :**
  - En local : `chmod 0700 ~/.ai-guard-dev` (ou choisissez un dossier neuf avec `AIGUARD_CONFIG=/chemin/prive`).
  - Sur Kubernetes PVC bloc : utilisez `fsGroupChangePolicy: OnRootMismatch` + `chmod 00700 /vol/private && chmod g-s /vol/private` (déjà intégré dans `deploy/kubernetes/homelab/base/gateway.yaml`).

## 7. Le navigateur affiche un avertissement TLS en mode SSO HTTPS local
- **Cause :** la pile HTTPS locale (`ovtp-ops` ou Homelab DEV/QA) signe ses certificats avec une CA privée dédiée.
- **Solution :** importez uniquement la **CA publique** (`ca.crt`) dans le trousseau système/navigateur. Ne désactivez **jamais** la vérification TLS et ne partagez **jamais** la clé privée `ca.key`.

## 8. `make verify-audit` échoue ou ne trouve pas de credential
- **Cause :** soit le gateway est arrêté, soit le port/dossier de config ne correspond pas à la pile active.
- **Solution :** lancez `make status` pour vérifier le port actif, puis :
  ```sh
  make verify-audit GATEWAY_PORT=8787
  ```

## 9. `make reset` refuse de retirer les conteneurs

Seuls les [conteneurs jetables](../quickstart.md#conteneurs-jetables) attribués à ce dépôt sont éligibles. Vérifiez le nom du projet, le chemin de configuration et la disponibilité de Docker. Conservez les fichiers privés et les volumes. Utilisez `make down` pour arrêter la pile par défaut.

## 10. Tests `lib` Rust (`egress_ack_tests`) qui dépassent la pile par défaut
- **Cause :** certaines combinaisons async/TLS nécessitent une pile thread de 8 Mio (identique à la CI).
- **Solution :**
  ```sh
  RUST_MIN_STACK=8388608 CARGO_TARGET_DIR=/tmp/ai-guard-target cargo test --locked --offline
  ```
