# Recettes MySQL 8.4 sur TCP

Cette recette autonome vérifie deux modes d’authentification sur le protocole MySQL classique. Ce serveur est une fixture jetable : en production, le serveur MySQL, ses certificats et ses comptes sont exploités par le client. L’intégration avec le gateway et les scénarios SQL-02 à SQL-06 sont des verdicts distincts, consignés dans `docs/engineering/`. La version anglaise est [README.md](README.md). [Contrat d’architecture](../../../docs/engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant)

| Profil | Compte QA | Paramètres client |
| --- | --- | --- |
| `mysql-password` | Mot de passe et `REQUIRE SSL` | Vérification du serveur, sans certificat client |
| `mysql-mtls` | Mot de passe et `REQUIRE X509` | Même vérification du serveur, plus certificat client et clé |

Les deux profils exigent TLS sur TCP. Avec `REQUIRE X509`, le serveur accepte un certificat client valide signé par la CA configurée. Le mot de passe reste requis. Le compte `qa_probe` est créé sans droits sur un schéma et le compte root est local au conteneur. [MySQL TLS](https://dev.mysql.com/doc/refman/8.4/en/using-encrypted-connections.html) · [MySQL ALTER USER](https://dev.mysql.com/doc/refman/8.4/en/alter-user.html)

## Préparer la recette

Prévoir Docker Compose, le client `mysql` 8.4 et OpenSSL 3 déjà disponibles. Fournir `QA_MYSQL_IMAGE_DIGEST` avec les 64 caractères hexadécimaux du digest de manifeste de l’image officielle MySQL 8.4 déjà disponible localement pour la plateforme. Chaque recette utilise un projet neuf et deux volumes de données distincts. Le plafond déclaré est d’un CPU et d’un Gio pour le serveur actif. Lancer un seul profil à la fois. [Politique de tirage Compose](https://docs.docker.com/reference/compose-file/services/#pull_policy)

Depuis la racine du dépôt, préparer un répertoire privé hors du checkout. La CA autosignée est propre à cette recette. Les certificats serveur ont chacun les SAN du nom TCP prévu, `localhost` sur le poste ou le nom de service sur le réseau du projet. La seconde CA et son certificat client servent uniquement aux refus.

```sh
umask 077
export QA_MYSQL_PRIVATE_DIR="$(mktemp -d /tmp/ai-guard-mysql.XXXXXX)"
export QA_MYSQL_PROJECT="ai-guard-mysql-$(openssl rand -hex 5)"
qa="$QA_MYSQL_PRIVATE_DIR"
mkdir -m 700 "$qa/ca" "$qa/other-ca" "$qa/password" "$qa/mtls" "$qa/client"
printf '[req]\ndistinguished_name=dn\n[dn]\n' > "$qa/req.cnf"

make_ca() {
  openssl req -config "$qa/req.cnf" -x509 -newkey rsa:3072 -sha256 -days 7 -noenc \
    -subj "/CN=$2" -keyout "$qa/$1/ca.key" -out "$qa/$1/ca.pem" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign'
}

issue_leaf() {
  leaf_path="$qa/$1"
  openssl req -config "$qa/req.cnf" -new -newkey rsa:2048 -sha256 -noenc -subj "/CN=$2" \
    -keyout "$leaf_path.key" -out "$leaf_path.csr"
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    "extendedKeyUsage=$4" > "$leaf_path.ext"
  if [ "$#" -eq 5 ]; then
    printf 'subjectAltName=%s\n' "$5" >> "$leaf_path.ext"
  fi
  openssl x509 -req -in "$leaf_path.csr" -CA "$qa/$3/ca.pem" \
    -CAkey "$qa/$3/ca.key" -CAcreateserial -days 3 -sha256 \
    -extfile "$leaf_path.ext" -out "$leaf_path.pem"
}

make_ca ca 'ai-guard MySQL QA'
make_ca other-ca 'ai-guard MySQL QA negative'
issue_leaf password/server mysql-password ca serverAuth 'DNS:localhost,DNS:mysql-password'
issue_leaf mtls/server mysql-mtls ca serverAuth 'DNS:localhost,DNS:mysql-mtls'
issue_leaf client/probe qa-probe ca clientAuth
issue_leaf client/other-probe qa-other-probe other-ca clientAuth

for profile in password mtls; do
  openssl rand -hex 24 > "$qa/$profile/root.password"
  openssl rand -hex 24 > "$qa/$profile/probe.password"
  openssl verify -CAfile "$qa/ca/ca.pem" -purpose sslserver \
    -verify_hostname localhost "$qa/$profile/server.pem"
done
openssl verify -CAfile "$qa/ca/ca.pem" -purpose sslclient "$qa/client/probe.pem"
```

Garder les deux clés de CA sur le poste émetteur. Compose monte uniquement la CA publique, le certificat et la clé du serveur choisi, et les deux mots de passe de ce profil. Pour un client isolé, utiliser un compte distinct ou un conteneur auquel on remet uniquement le certificat public de CA, le mot de passe `qa_probe` et, pour le mTLS, sa propre paire. Le volume et la clé serveur restent au service MySQL. Le certificat client négatif et son matériel restent dans le périmètre QA. Les commandes loopback exécutées par le compte de préparation vérifient le protocole avec ce compte. [Politique PKI du dépôt](../../../docs/engineering/INFRASTRUCTURE_PKI.md) · [OpenSSL req](https://docs.openssl.org/3.0/man1/openssl-req/) · [OpenSSL x509](https://docs.openssl.org/3.0/man1/openssl-x509/)

Les secrets Compose provenant de fichiers sont des montages en lecture seule. Adapter la lisibilité des seuls fichiers montés à l’UID MySQL effectif de l’image. Avec Docker Desktop et ces répertoires hôte en `0700`, on peut rendre lisibles en `0444` les seuls fichiers serveur QA ci-dessous pour éviter de dépendre du remappage UID/GID. Les clés de CA et clés clients gardent leur mode privé. [Mode et UID des secrets Compose](https://docs.docker.com/reference/compose-file/services/#secrets)

```sh
chmod 0444 "$qa/ca/ca.pem"
for profile in password mtls; do
  chmod 0444 "$qa/$profile/server.pem" "$qa/$profile/server.key" \
    "$qa/$profile/root.password" "$qa/$profile/probe.password"
done
```

## Exécuter les deux profils à tour de rôle

Le serveur publie uniquement `127.0.0.1:${QA_MYSQL_PORT:-13306}` sur l’hôte. Pour le client natif, `localhost` avec `--protocol=TCP` force TCP et valide le SAN. Un client déjà présent sur le réseau du projet peut utiliser le nom du service sélectionné et le port 3306, sans montage serveur. Une recette depuis un autre hôte nécessite un endpoint privé et un SAN approuvés par son propriétaire. [Modes TLS du client MySQL](https://dev.mysql.com/doc/refman/8.4/en/connection-options.html)

Le SQL de profil s’exécute après la création du compte QA, pendant l’initialisation du volume neuf avant l’écoute TCP. Un volume existant conserve sa configuration. [Entrypoint MySQL 8.4](https://github.com/docker-library/mysql/blob/master/8.4/docker-entrypoint.sh)

Définir les aides ci-dessous pour exécuter les contrôles sans saisie et sans mot de passe dans les arguments ou l’environnement du client. Le fichier d’options et les sorties détaillées restent dans un répertoire temporaire privé supprimé en fin de contrôle. Le tiret en entrée sélectionne un mot de passe volontairement faux, distinct de ceux générés en hexadécimal. Le contrôle positif exige le compte exact, un résultat SQL, une session TLS et `require_secure_transport` actif. Chaque refus exige le code attendu et une sortie SQL vide. Lorsque le client coupe TLS avec le bon mot de passe, MySQL peut renvoyer `1045` au contrôle de `REQUIRE SSL` ou `REQUIRE X509` avant la garde globale `3159`. Les témoins positifs encadrent cet essai. [Fichiers d’options MySQL](https://dev.mysql.com/doc/refman/8.4/en/option-files.html) · [Variables serveur MySQL](https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_require_secure_transport) · [Ordre des contrôles MySQL 8.4.13](https://github.com/mysql/mysql-server/blob/mysql-8.4.13/sql/auth/sql_authentication.cc#L3955-L3993)

```sh
compose_mysql() { docker compose -f tests/e2e/mysql/compose.yaml "$@"; }
mysql_case() (
  set +a +x
  umask 077
  unset MYSQL_PWD password
  export LC_ALL=C
  label=$1 expected=$2 secret_file=$3 tls_mode=$4
  shift 4
  if [ "$secret_file" = "-" ]; then
    password=invalid-qa-fixture
  else
    IFS= read -r password < "$secret_file" || return 1
    case "$password" in ''|*[!0-9a-f]*) return 1 ;; esac
    [ "${#password}" -eq 48 ] || return 1
  fi
  probe_dir="$(mktemp -d "$qa/client/query.XXXXXX")" || return 1
  trap 'rm -f "$probe_dir/options.cnf" "$probe_dir/out" "$probe_dir/err"; rmdir "$probe_dir"' EXIT
  printf '[client]\npassword=%s\n' "$password" > "$probe_dir/options.cnf" || return 1
  unset password
  code=0 mysql_errno=unknown
  mysql --defaults-file="$probe_dir/options.cnf" --no-login-paths \
    --protocol=TCP --connect-timeout=5 --batch --skip-column-names \
    --host="${QA_MYSQL_HOST:-localhost}" \
    --port="${QA_MYSQL_CLIENT_PORT:-${QA_MYSQL_PORT:-13306}}" \
    --user=qa_probe --ssl-mode="$tls_mode" "$@" \
    --execute="SELECT 'qa-ok', CURRENT_USER(), VERSION(), IF(@@GLOBAL.require_secure_transport, 'secure-required', 'secure-not-required'); SHOW SESSION STATUS LIKE 'Ssl_cipher'; SHOW SESSION STATUS LIKE 'Ssl_version';" \
    > "$probe_dir/out" 2> "$probe_dir/err" || code=$?

  if [ "$expected" = ok ] && [ "$code" -eq 0 ]; then
    if proof=$(awk -F '\t' '
      $1 == "qa-ok" && $2 == "qa_probe@%" && $3 ~ /^8\.4\./ && $4 == "secure-required" { version = $3 }
      $1 == "Ssl_cipher" && length($2) { cipher = 1 }
      $1 == "Ssl_version" && $2 ~ /^TLSv1\.[23]$/ { tls = $2 }
      END {
        if (NR != 3 || !version || !cipher || !tls) exit 1
        print version, tls
      }
    ' "$probe_dir/out"); then
      printf '%s PASS %s\n' "$label" "$proof"
      return 0
    fi
  elif [ "$code" -ne 0 ] && [ ! -s "$probe_dir/out" ]; then
    mysql_errno=$(awk '$1 == "ERROR" && $2 ~ /^[0-9]+$/ { print $2; exit }' "$probe_dir/err")
    case "$expected:$mysql_errno" in
      server-tls:2026|credentials:1045|client-cert:2026|client-cert:1045|plaintext:1045|plaintext:3159)
        printf '%s PASS refused=%s\n' "$label" "$mysql_errno"
        return 0 ;;
    esac
  fi
  printf '%s FAIL unexpected result (exit=%s errno=%s)\n' "$label" "$code" "${mysql_errno:-unknown}" >&2
  return 1
)
wait_mysql_ready() {
  attempts=0
  until mysql_case "$@" 2>/dev/null; do
    attempts=$((attempts + 1))
    if [ "$attempts" -ge 20 ]; then
      printf '%s\n' 'MySQL readiness not confirmed' >&2
      return 1
    fi
    sleep 1
  done
}
compose_mysql --profile mysql-password config --quiet
compose_mysql --profile mysql-mtls config --quiet
```

Lancer d’abord le profil mot de passe depuis le client natif. Vérifier son arrêt avant le mTLS. L’alias `127.0.0.1` atteint le même port mais ne correspond à aucun SAN du certificat.

```sh
(
  set -eu
  export QA_MYSQL_HOST=localhost QA_MYSQL_CLIENT_PORT="${QA_MYSQL_PORT:-13306}"
  secret_file="$qa/password/probe.password"
  trap 'compose_mysql --profile mysql-password stop mysql-password' EXIT
  compose_mysql --profile mysql-password up -d --pull never mysql-password
  wait_mysql_ready password-positive ok "$secret_file" VERIFY_IDENTITY --ssl-ca="$qa/ca/ca.pem"
  mysql_case password-wrong-ca server-tls "$secret_file" VERIFY_IDENTITY --ssl-ca="$qa/other-ca/ca.pem"
  QA_MYSQL_HOST=127.0.0.1 mysql_case password-wrong-name server-tls "$secret_file" VERIFY_IDENTITY --ssl-ca="$qa/ca/ca.pem"
  mysql_case password-wrong-password credentials - VERIFY_IDENTITY --ssl-ca="$qa/ca/ca.pem"
  mysql_case password-no-tls plaintext "$secret_file" DISABLED
  mysql_case password-positive-again ok "$secret_file" VERIFY_IDENTITY --ssl-ca="$qa/ca/ca.pem"
  compose_mysql --profile mysql-password stop mysql-password
  trap - EXIT
)
```

```sh
(
  set -eu
  export QA_MYSQL_HOST=localhost QA_MYSQL_CLIENT_PORT="${QA_MYSQL_PORT:-13306}"
  secret_file="$qa/mtls/probe.password"
  client_cert="$qa/client/probe.pem"
  client_key="$qa/client/probe.key"
  trap 'compose_mysql --profile mysql-mtls stop mysql-mtls' EXIT
  compose_mysql --profile mysql-mtls up -d --pull never mysql-mtls
  wait_mysql_ready mtls-positive ok "$secret_file" VERIFY_IDENTITY \
    --ssl-ca="$qa/ca/ca.pem" --ssl-cert="$client_cert" --ssl-key="$client_key"
  mysql_case mtls-no-client-cert credentials "$secret_file" VERIFY_IDENTITY --ssl-ca="$qa/ca/ca.pem"
  mysql_case mtls-wrong-client-ca client-cert "$secret_file" VERIFY_IDENTITY \
    --ssl-ca="$qa/ca/ca.pem" --ssl-cert="$qa/client/other-probe.pem" --ssl-key="$qa/client/other-probe.key"
  mysql_case mtls-wrong-server-ca server-tls "$secret_file" VERIFY_IDENTITY \
    --ssl-ca="$qa/other-ca/ca.pem" --ssl-cert="$client_cert" --ssl-key="$client_key"
  mysql_case mtls-wrong-password credentials - VERIFY_IDENTITY \
    --ssl-ca="$qa/ca/ca.pem" --ssl-cert="$client_cert" --ssl-key="$client_key"
  mysql_case mtls-positive-again ok "$secret_file" VERIFY_IDENTITY \
    --ssl-ca="$qa/ca/ca.pem" --ssl-cert="$client_cert" --ssl-key="$client_key"
  compose_mysql --profile mysql-mtls stop mysql-mtls
  trap - EXIT
)
```

Le dernier contrôle positif doit repasser après chaque série. Une déconnexion générique, un timeout ou un échec de disponibilité ne valident aucun refus attendu. Conserver le profil, les versions serveur et TLS et les catégories de résultat. Les volumes QA restent disponibles après l’arrêt. [Vérification de la session TLS](https://dev.mysql.com/doc/refman/8.4/en/using-encrypted-connections.html)

La [fixture gateway SQL-06](GATEWAY_FIXTURE.md) prépare les schémas neufs et les comptes dédiés aux tests applicatifs.

## Publication MySQL owned sur cible neuve (QA)

Utiliser deux fichiers privés au format de registre de tenants existant.
Passer le registre opérateur avec `--registry` et celui utilisé au démarrage
par le gateway de la même installation avec `--gateway-registry` (option
`--tenants-file` du gateway). Avant de lire les fichiers d’authentification,
le CLI vérifie que le tenant choisi a le même namespace, hôte, port et schéma
dans les deux registres. Chaque registre doit déclarer des cibles distinctes
pour les différents tenants. Le compte SQL de l’opérateur doit différer de
tous les comptes gateway déclarés pour le même hôte et port. La comparaison
des hôtes déclarés ignore la casse ASCII. Vérifier les alias au niveau du
déploiement. Utiliser un schéma dédié vide et écarter les autres écritures et
l’administration du schéma pendant la publication.

Le CLI ouvre uniquement les fichiers d’authentification de l’opérateur. Les
deux profils TLS exigent un fichier de mot de passe et vérifient le nom du
serveur et sa chaîne de certificats à partir de l’AC configurée. En mTLS,
référencer aussi le certificat et la clé du client opérateur. Avant la
publication, la connexion vérifie que le serveur a retenu le nom de compte
opérateur attendu.
[Exigences du compte opérateur et de la cible](OWNED_PREPARATION.md#compte-opérateur-du-prévol)

Obtenir l’UUID serveur attendu indépendamment, depuis une session
d’administration de confiance sur le serveur visé (`SELECT @@GLOBAL.server_uuid`).
Attribuer une fois les UUID de l’opération, de l’installation et de la source,
puis les conserver avec le format choisi. Utiliser des UUID canoniques non nuls,
en minuscules et avec tirets.

Pour déclarer la source owned dans le registre du gateway, ajouter
`storage.owned_source` sur le tenant MySQL sélectionné. Remplacer les valeurs
d’exemple par les UUID attribués à la source et l’UUID du serveur attendu.
Le tenant, la base et le namespace viennent de la même entrée du registre.

```json
{
  "schema_version": 15,
  "server_uuid": "00000000-0000-4000-8000-000000000001",
  "operation_id": "00000000-0000-4000-8000-000000000002",
  "installation_id": "00000000-0000-4000-8000-000000000003",
  "source_id": "00000000-0000-4000-8000-000000000004"
}
```

Le format est 14 ou 15. Choisir `password` dans
`storage.authentication.mode` pour TLS avec mot de passe ou
`password_and_mtls` pour TLS avec mot de passe et certificat client.
Les deux modes exigent l’AC configurée et la vérification du nom du serveur.
Le choix du transport reste indépendant du format.

Le registre opérateur peut omettre `owned_source`. S’il le déclare, ses
valeurs doivent correspondre exactement au registre du gateway. Les
registres de recette qui l’omettent dans les deux fichiers continuent
d’utiliser les arguments explicites du CLI. Si le registre du gateway le
déclare, utiliser le même format et les mêmes UUID dans les arguments
ci-dessous. Le CLI les compare avant d’ouvrir une connexion MySQL. Pour une
cible au format 14, définir `schema_version` à 14 et passer
`--schema-version 14`.

```sh
agentsandbox prepare-mysql-owned \
  --registry "${QA_MYSQL_OPERATOR_REGISTRY:?}" \
  --gateway-registry "${QA_MYSQL_GATEWAY_REGISTRY:?}" --tenant "${QA_MYSQL_TENANT:?}" \
  --schema-version 15 --server-uuid "${QA_MYSQL_SERVER_UUID:?}" \
  --operation-id "${QA_MYSQL_OPERATION_ID:?}" \
  --installation-id "${QA_MYSQL_INSTALLATION_ID:?}" \
  --source-id "${QA_MYSQL_SOURCE_ID:?}"
```

En cas de succès, la sortie standard contient un seul reçu JSON vérifié.
Après la perte d’un reçu, répéter la commande avec la même cible, le même
format et les mêmes UUID, en ajoutant `--verify-only`. Ce mode refuse un
schéma vide avant toute installation. Dans un instantané en lecture seule sur
la session SQL verrouillée, il contrôle le manifeste, l’ancre exacte de
l’opération, le tenant et le namespace, la chaîne et ses projections initiales.
Le catalogue contient 30 tables au format 14 et 35 au format 15. L’ancre de
création reste en séquence 2. La tête initiale en séquence 5 inclut les
genèses et marqueurs d’identité, de workload et de registre broker. Les
autres projections restent vides. Une correspondance exacte rend la même
tête de publication. Une cible incomplète, étrangère, divergente ou passée
au-delà de la publication initiale est refusée et conservée.

La recette physique du catalogue étendu reste `NOT_RUN`. Un gateway ouvre
un tenant MySQL owned comme décrit plus bas ; ses routes humaines et
techniques restent fermées.
[Publication et vérification](OWNED_PREPARATION.md#garde-et-publication)

Sur MySQL 8.4.13 sous Docker Desktop ARM64, `prepare-mysql-owned` construit
depuis `38b64857` du 27 novembre a exercé les catalogues de 12 et 17 tables
avec leur tête initiale en séquence 2. La publication et le rejeu exact passent au
format 14 avec mot de passe et TLS et au format 15 avec mot de passe et mTLS.
Chaque rejeu restitue les mêmes octets de reçu et préserve la tête d’audit
initiale et les projections. Le CLI refuse un UUID serveur différent, des
cibles de registre divergentes et un schéma étranger non vide sans modifier
l’état contrôlé.
[Reçu du CLI et preuve distincte du libtest](OWNED_PREPARATION.md#recettes-physiques)

L’opérateur prend en charge tout transfert d’historique lors d’un changement
de stockage. Un gateway compilé sans stockage MySQL refuse ce profil, et le
diagnostic hors ligne compilé sans stockage MySQL affiche alors
`registry.mysql_owned_unavailable`. Un
gateway compilé avec ouvre la source par la closure des sources humaines,
comme le décrit
[Démarrage du gateway sur un tenant MySQL owned](#démarrage-du-gateway-sur-un-tenant-mysql-owned).
Le reçu de publication ou de vérification couvre seulement la commande
opérateur. Le démarrage du gateway, l’epoch du propriétaire, la restauration
et SQL-04 à SQL-06 exigent des contrôles distincts.

## Compte d’exécution d’une source owned

Le Store d’exécution d’une source owned se connecte avec son propre compte
d’exécution, jamais avec le compte de préparation. Lui accorder exactement
ces droits, avec le nom du schéma écrit littéralement (`_` et `%` échappés)
et l’hôte limité à l’adresse du gateway (`192.0.2.10` la représente) :

```sql
GRANT SELECT, INSERT, UPDATE, TRIGGER, EVENT ON `tenant\_a\_audit`.* TO 'gateway_a'@'192.0.2.10';
GRANT SHOW_ROUTINE ON *.* TO 'gateway_a'@'192.0.2.10';
```

Ne pas accorder `DELETE` : le Store ne supprime jamais de ligne et refuse un
compte qui le détient. L’historique ne fait que s’allonger ; sans `DELETE`,
un credential d’exécution divulgué ne peut pas retirer la fin de la chaîne,
ce que le rejeu du préfixe restant ne révélerait pas à lui seul. Refuser
`DELETE` n’empêche que la suppression : avec `UPDATE`, un tel credential
peut encore réécrire la chaîne de façon cohérente, ses liens étant des
empreintes sans clé. Les points de contrôle signés relèvent d’un gate
distinct. TRIGGER et
EVENT rendent visibles au compte les
triggers et events du schéma, et SHOW_ROUTINE ses routines. TRIGGER et
EVENT permettent aussi au compte de créer des triggers et des events dans
son schéma. MySQL 8.4 active le journal binaire par défaut et refuse alors la
création d’un trigger à un compte sans `SUPER` (erreur 1419) tant que
`log_bin_trust_function_creators` garde sa valeur par défaut `0`. Le garder à
`0` en production ; seul le serveur jetable de la recette le règle à `1`, pour
son trigger de fixture. Le Store ne détecte un objet étranger qu’à l’ouverture de la
source : durcir donc le compte en limitant son hôte à l’adresse du gateway,
en réservant au gateway son mot de passe et sa clé client, sans le réutiliser
ailleurs et, si votre déploiement MySQL le permet, en auditant le DDL du
schéma. Le Store refuse
le compte s’il a `DELETE`, un rôle actif, un `REVOKE`, une option de
délégation, un second grant ou un grant à joker sur le schéma, un grant de
table, de colonne ou de routine, un autre droit global ou un droit DDL comme
`CREATE`. Seul le compte de préparation détient le DDL des tables, des index
et du catalogue. Utiliser `REQUIRE SSL` pour le profil
mot de passe et `REQUIRE X509` pour le profil mTLS.

À chaque ouverture, sur la session dédiée qui détient le verrou de la source,
le Store vérifie ces droits, le catalogue exact du format choisi et l’absence
de trigger, d’event, de routine et de partition dans le schéma. Il rejoue
ensuite toute la chaîne et compare son ancre de création à la source
configurée. Un tenant MySQL owned n’a pas encore de binding Review runner
ni de politique egress : `runner_review_bindings` et, au format 15, les cinq
tables `egress_policy_*` doivent être vides, et un événement d’autorité
Review autre qu’une incarnation ou un événement egress dans la chaîne est
refusé. Un contrôle en échec
n’écrit rien et la source reste fermée.

L’ouverture vérifie toute la chaîne et chaque table de projection, hors de
tout epoch du propriétaire, en 120 secondes au plus. Les opérations suivantes
du même Store ne vérifient que leur delta dans le budget de 8 secondes : sous
le verrou de la source, la ligne d’état de l’audit et la dernière ligne
doivent être exactement la tête que ce Store a vérifiée et validée, seules
les lignes qu’il a ajoutées depuis sont rejouées, et les projections sont
terminées en mémoire. Tout autre changement de la tête, de la dernière ligne
ou des octets de payload est refusé avec `OwnedSnapshotChanged` et ferme
l’epoch.

Limites publiées de cette vérification :

- Une modification en place d’une ligne ancienne ou d’une projection par une
  autre session disposant de droits DML n’est pas vue par le Store ouvert.
  L’ouverture suivante la refuse.
- Un droit, un trigger, un event ou une routine ajoutés après une ouverture
  ne sont vus qu’à l’ouverture suivante.
- Une copie plus ancienne du schéma restaurée sur le même UUID de serveur
  n’est pas détectée : la V1 ne conserve aucun témoin de tête vérifiée hors
  de la base.

La session dédiée attend au plus 8 secondes un verrou de ligne ou de
métadonnées extérieur. À l’annulation d’une opération ou à l’abandon de la
session par le Store, celui-ci envoie `COM_QUIT` sous 2 secondes et ferme la
socket. Le serveur annule alors la transaction ouverte et libère le verrou de
la source. Un deadlock, une attente de verrou expirée, une session perdue ou
tuée et un commit incertain ferment l’epoch. Le même Store refuse ensuite
toute opération sans ouvrir de nouvelle session. Un nouveau Store doit
rouvrir et vérifier la source.

Chaque ouverture de la source par le propriétaire retenu de sa closure de
sources humaines inscrit une incarnation Review : un événement de kind
`control.review_authority.incarnation` portant le même enregistrement
`SourceIncarnationV1` qu’un Store tenant SQLite natif, avec la closure, son
empreinte, l’empreinte de la configuration publique et l’incarnation du
propriétaire. La première se chaîne à l’ancre de création en séquence
2, chaque suivante à sa précédente et à la tête d’audit qu’elle prolonge. Un
rejeu de la même opération rend le même reçu et une révision attendue
périmée est refusée sans effet. `review_authority_meta` reste vide jusqu’à
la première incarnation. Elle porte ensuite une ligne : reçus de l’ancre et
de la dernière incarnation, révision et autorité recalculée depuis la chaîne,
en JSON canonique avec son SHA-256 séparé par domaine
(`ai-guard:mysql-review-authority-projection:v1`). Le Store compare cette ligne à la chaîne
rejouée à chaque ouverture et dans chaque transaction d’écriture. La
vérification opérateur `--verify-chain` applique les contrôles de
l’ouverture : cette comparaison exacte, les tables `runner_review_bindings`
et `egress_policy_*` vides, et le refus d’un type d’événement de contrôle
qu’un tenant MySQL owned ne prend pas en charge.

La recette du Store `tests/mysql_owned_runtime.rs` exerce ces règles sur deux
schémas neufs, au format 14 avec mot de passe et TLS puis au format 15 avec
mot de passe et mTLS. Sa configuration JSON privée désigne le point d’accès
loopback, l’UUID serveur attendu, la CA, les comptes de préparation et
d’exécution de chaque profil, un compte d’exécution qui détient aussi
`CREATE`, un certificat client d’une autre CA, un schéma témoin et un compte
de fixture. Les comptes de la recette détiennent exactement :

| Compte | Droits | Portée |
|---|---|---|
| Préparation (`operator`) | DDL des tables, des index et du catalogue, DML ; pour le seul oracle History d’`OWNED_PREPARATION.md`, aussi `DELETE` | Son schéma jetable |
| Exécution (`runtime`) | `SELECT`, `INSERT`, `UPDATE`, `TRIGGER`, `EVENT`, `SHOW_ROUTINE` global, jamais `DELETE` | Son schéma |
| Exécution surdotée | Les droits d’exécution plus `CREATE`, à refuser | Son schéma |
| Fixture (`admin`) | `CONNECTION_ADMIN`, et `SELECT`, `UPDATE`, `TRIGGER` sur les deux schémas (MySQL n’accorde un droit sur une table qu’une fois celle-ci créée) | Les deux schémas jetables |

Ces droits de fixture sont propres à la recette et n’appartiennent jamais à
une installation. Le compte de fixture termine la session dédiée, pose un
trigger étranger et fait diverger la projection Review, que l’ouverture et
`--verify-chain` doivent refuser. MySQL 8.4 active le journal binaire par
défaut : l’administrateur du serveur jetable règle donc
`log_bin_trust_function_creators = 1` pour le trigger de fixture, réglage
lui aussi propre à la recette. Chaque recette publie sa propre source neuve :
supprimer et recréer les deux schémas entre deux recettes.

```sh
export AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG="$QA_MYSQL_PRIVATE_DIR/runtime-qa.json"
cargo test --locked --offline --test mysql_owned_runtime -- \
  --ignored --exact owned_runtime_store_reopens_extends_and_closes_its_epoch --test-threads=1
# Après avoir recréé les deux schémas :
cargo test --locked --offline --test mysql_owned_runtime -- --ignored --exact \
  owned_startup::owned_human_startup_opens_the_mysql_source_and_records_its_incarnation --test-threads=1
# Après avoir recréé à nouveau les deux schémas :
cargo test --locked --offline --bin agentsandbox -- --ignored --exact \
  gateway_config::human_sources::tests::mysql_gateway::owned_gateway_starts_on_a_fresh_mysql_tenant_with_its_technical_routes_closed \
  --test-threads=1
```

Cette recette couvre le Store et l’ouverture de la source par le
propriétaire retenu d’une closure de sources humaines (`owned_startup`). Le
démarrage du gateway ci-dessous a sa propre recette et son verdict dans
`docs/engineering/`.

## Démarrage du gateway sur un tenant MySQL owned

En mode `owned_sources`, le gateway ouvre un tenant MySQL owned à partir de
trois entrées privées qui doivent concorder :

- l’entrée du registre des tenants, avec `storage.owned_source` et **sans**
  `runner_token_file` ni `viewer_token_file`. Un tenant MySQL owned n’a
  aucun credential runner/viewer ; en déclarer un est refusé
  (`registry.mysql_owned_technical_credential`). Tout autre tenant garde ses
  deux fichiers de clé ;
- la closure des sources humaines, dont l’entrée `mysql_sources` lie le
  tenant, la source, l’installation, le namespace, le format, l’UUID
  serveur, le schéma canonique, l’hôte, le port et le reçu de l’ancre de
  création en séquence 2 ;
- l’enveloppe de credentials, fournie avec `--human-credentials-envelope`
  exactement quand l’union contient aussi un tenant SQLite. Sans elle, le
  démarrage est refusé avec `owned_envelope_required`. Une union de tenants
  MySQL owned seulement n’a pas d’enveloppe, et l’option est alors refusée
  avec `owned_envelope_refused`.

Une entrée de registre qui déclare `storage.owned_source` est refusée hors
du mode `owned_sources`, et dans ce mode tout tenant MySQL doit la déclarer.

Avant toute connexion, le gateway compare le registre à la closure ; toute
différence refuse le démarrage. Le propriétaire retenu ouvre ensuite le
Store, qui prouve les droits, le catalogue et toute la chaîne, compare son
ancre à la closure et inscrit une incarnation Review sous l’epoch d’écriture
du propriétaire.

Sur un tel tenant, ces routes sont fermées, en échec fermé :

| Famille de routes | Comportement |
|---|---|
| Routes runner et viewer | Fermées : le tenant n’a aucun credential runner/viewer. Un bearer qui n’est pas un credential humain local reçoit `503 identity_unavailable`, comme dans toute union owned, de même qu’un credential humain local inconnu sur ces routes. |
| Routes humaines de ce tenant | Fermées jusqu’aux lectures humaines MySQL : aucun credential humain local de ce tenant n’est découvert. Un credential humain local inconnu reçoit `401 credential_invalid`, et une requête sans bearer `401 authentication_required`. |
| OIDC owned | Pris en charge avec les tenants MySQL owned (refus `owned_mysql_oidc_unavailable` levé ; profil OIDC, autorisation de contexte, ressources et événements routés vers `TenantStore::Mysql`). |
| Sessions Kubernetes V2 (MySQL owned formats 14/15) | Prises en charge via le ledger déterministe event-sourcé de `MysqlAuditStore` (`control.kubernetes.session.mysql.*` dans la table ACID `ai_guard_audit_event`, zéro DDL runtime, quotas, idempotence, unicité d’UID et observation terminale avant règlement). |
| Commandes de maintenance owned (`human-sources` fresh, binding Review, activation, identité broker) | Refusées avant tout effet avec `owned_mysql_maintenance_unavailable`. |
| Politiques workload, rétention du relais et autres politiques propres à SQLite | Refusées à la validation du registre, comme avant. |

Les tenants SQLite de la même union gardent leurs routes et leurs
credentials.
