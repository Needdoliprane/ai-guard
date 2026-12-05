# Canal de conversation et STOP natif dans Chromium

Ce banc macOS démarre le gateway SQLite, le dashboard Rust et un broker enrôlé avec son gardien Full3 sur loopback. Chromium utilise le contexte personnel pour lancer un worker, écrire une consigne et demander son arrêt. Un contexte d’administration du même tenant relit le terminal, le quota et l’allocation. Le banc observe le conteneur sur un moteur Docker local et rapproche ses événements avec la session.

## Préparer les outils

Depuis la racine du dépôt, disposer de Rust, de Node, de jq, de Docker Desktop, du module Playwright et de son Chromium local. Les dépendances de `front/` proviennent du fichier de verrouillage. Le worker de base doit fournir le compilateur Rust, `tar`, `find`, un utilisateur 1000:1000 et le profil de confinement du worker. Les clients fournisseurs et leurs credentials sont inutiles pour ce parcours.

Créer un répertoire privé court pour les sockets Full3 et les profils de navigateur. Les commandes suivantes s’exécutent dans le même shell.

```sh
umask 077
C4_ROOT=$(mktemp -d "${C4_TMP_PARENT:-/tmp}/ag.XXXXXX")
mkdir -m 700 "$C4_ROOT/t" "$C4_ROOT/s"
export TMPDIR="$C4_ROOT/t" C4_STATE_DIR="$C4_ROOT/s"
export C4_DOCKER=$(command -v docker)
export C4_DOCKER_ENDPOINT=$("$C4_DOCKER" context inspect --format '{{(index .Endpoints "docker").Host}}')
export C4_FRONT_DIR="$PWD/front/dist"
export C4_MODE=conversation
```

Renseigner `C4_PLAYWRIGHT_MODULE` et `C4_CHROMIUM` avec les chemins absolus du module ESM Playwright et de son exécutable Chromium déjà installés. `C4_IMAGE` désigne le tag local dédié choisi pour cet essai. `C4_WORKER_IMAGE` désigne l’image de base locale. Exporter ces quatre variables. Le banc vérifie l’ID immuable de l’image, utilise le socket Unix explicite et démarre les workers en réseau `none`.

```sh
C4_PEER_TARGET=exchange
if test "$C4_MODE" = uncertain; then C4_PEER_TARGET=exit-before-ack; fi
"$C4_DOCKER" --host "$C4_DOCKER_ENDPOINT" build --network=none --pull=false \
  --build-arg "WORKER_IMAGE=$C4_WORKER_IMAGE" --target "$C4_PEER_TARGET" \
  --file tests/support/conversation-peer.Dockerfile --tag "$C4_IMAGE" tests/support
npm --prefix front run build
cargo build --release --locked --offline --bin agentsandbox --message-format=json > "$C4_ROOT/build.jsonl"
export C4_CLI=$(jq -r 'select(.reason=="compiler-artifact" and .target.name=="agentsandbox" and .executable!=null) | .executable' "$C4_ROOT/build.jsonl")
C4_DEPS=$(dirname "$C4_CLI")/deps
C4_SERDE_JSON=$(jq -r --arg deps "$C4_DEPS/" 'select(.reason=="compiler-artifact" and .target.name=="serde_json") | .filenames[] | select(startswith($deps) and endswith(".rlib"))' "$C4_ROOT/build.jsonl" | head -n 1)
test -x "$C4_CLI" && test -f "$C4_SERDE_JSON"
C4_HARNESS="$C4_ROOT/harness"
rustc --edition 2024 -D warnings -L "dependency=$C4_DEPS" --extern "serde_json=$C4_SERDE_JSON" \
  tests/e2e/owned_conversation/harness.rs -o "$C4_HARNESS"
```

## Exécuter un parcours

```sh
"$C4_HARNESS" prepare
"$C4_HARNESS" serve &
C4_SITE_PID=$!
while test ! -f "$C4_STATE_DIR/ready.json" && kill -0 "$C4_SITE_PID" 2>/dev/null; do sleep 1; done
test -f "$C4_STATE_DIR/ready.json" && node front/tests/browser_owned_execution_live.mjs
```

| Mode | Parcours attendu |
|---|---|
| `conversation` | Le pair répond à la poignée de main. Une consigne produit cinq étapes auditées. Le STOP personnel ferme l’époque. Le code de sortie du conteneur est 137, le quota revient à zéro et l’allocation est non facturable. Un second worker est ensuite admis sur la même installation. |
| `uncertain` | Le pair valide la consigne puis sort avant l’accusé. Chromium vérifie la livraison incertaine après relecture et compte les nouvelles soumissions. |
| `batch` | Le worker exécute `/usr/bin/sleep 450`. Le parcours vérifie deux lancements, les STOP personnels, les sorties moteur et les allocations. |

Pour vérifier l’enveloppe JSON du parcours `conversation`, exporter `C4_MESSAGE_CASE=escaped_8192` avant le navigateur. Chromium insère une consigne de 8 192 octets UTF-8 contenant du texte et des tabulations. Le test vérifie le compteur visible, l’unique POST de plus de 16 Kio, le rattachement à la session et à l’époque, l’empreinte du contenu retournée par le contrôle et les cinq reçus dans la chronologie. Le rapport retient les tailles et les empreintes. Le champ est photographié avant cette saisie. `C4_MESSAGE_CASE=short` est la valeur par défaut. Une reprise conserve la variante choisie.

Choisir le mode avant `prepare`. Utiliser une nouvelle installation privée et la cible Docker correspondante pour chaque mode. Le contrôle résout la capacité annoncée par le broker. Le navigateur doit également sélectionner explicitement le mode conversationnel. La cible générique n’utilise aucun fournisseur.

Le conducteur vérifie le focus, la sélection et la borne de 8 192 octets de l’éditeur pour cinq largeurs en clair et en sombre. `browser-report.json` contient les identifiants observés, l’empreinte du bundle, les reçus de l’API humaine et le dernier stade atteint. `engine-liveN.json`, `engine-exitN.json` et `engine-eventsN.jsonl` identifient les démarrages et sorties indépendamment du navigateur. Les images se trouvent sous `captures/`.

En cas de fermeture du navigateur, `C4_RESUME=1` relit les reçus retenus sur la même installation. Une préparation ou un STOP soumis avec réponse inconnue demande la relecture du reçu d’origine. `C4_START_GATE` peut désigner un fichier dont la présence diffère tout nouveau lancement pendant une mesure de charge distincte. `C4_GATEWAY_LISTEN` et `C4_DASHBOARD_LISTEN` peuvent fixer deux adresses distinctes sur `127.0.0.1`.

## Retirer les ressources

Pour suivre la publication du terminal et la retraite du gardien au-delà du dernier affichage Chromium, exporter `C4_KEEP_SERVICES=1` avant le navigateur. À la fin des observations, terminer la surveillance et attendre les services. Le gardien peut rester chargé d’un worker en réconciliation. Sa fin s’observe séparément après le retrait des ressources identifiées.

```sh
touch "$C4_STATE_DIR/browser-done"
wait "$C4_SITE_PID"
"$C4_HARNESS" cleanup
```

Le nettoyage rapproche le namespace initial vide, les opérations de lancement, les tentatives du Store, les identités Docker et l’autorité enrôlée. `cleanup-plan.json` enregistre les identités avant retrait et `cleanup.json` l’inventaire final. Le tag de l’image reste sous la responsabilité de la personne qui l’a créé. Les bases SQLite, sauvegardes, fichiers d’admission et profils du navigateur restent dans le répertoire privé. Pour partager une preuve, sélectionner les reçus, statistiques et captures vérifiés.
