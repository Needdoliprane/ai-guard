# MySQL 8.4 recipes over TCP

French version: [README.fr.md](README.fr.md). Both versions carry the same commands.

This self-contained recipe checks the two authentication modes of the classic MySQL protocol against a disposable local server. The server is a test fixture: in production the MySQL server, its certificates and its accounts are operated by the customer, and ai-guard only qualifies its own connector and gateway against them. The gateway wiring and the application-level qualification (SQL-02 to SQL-06) are described in [the test strategy](../../../docs/engineering/TEST_STRATEGY.md#stockage-sql-configurable--à-qualifier); passing this preflight alone qualifies nothing. [Architecture contract](../../../docs/engineering/ARCHITECTURE_CONTRACT.md#stockage-sql-par-tenant)

| Profile | QA account | Client settings |
| --- | --- | --- |
| `mysql-password` | Password and `REQUIRE SSL` | Server verification, no client certificate |
| `mysql-mtls` | Password and `REQUIRE X509` | Same server verification, plus client certificate and key |

Both profiles require TLS over TCP. With `REQUIRE X509` the server accepts a valid client certificate signed by the configured CA, and the password is still required. The `qa_probe` account has no rights on any schema and the root account is local to the container. [MySQL TLS](https://dev.mysql.com/doc/refman/8.4/en/using-encrypted-connections.html) · [MySQL ALTER USER](https://dev.mysql.com/doc/refman/8.4/en/alter-user.html)

## Prepare the recipe

You need Docker Compose, the MySQL 8.4 client and OpenSSL 3. Set `QA_MYSQL_IMAGE_DIGEST` to the 64 hexadecimal characters of the manifest digest of the official MySQL 8.4 image for your platform, **already present locally**: Compose never pulls it (`pull_policy: never`), so the image stays pinned by digest. Pull it once, by digest, from a network you trust, for example `docker pull mysql@sha256:<digest>` after checking the digest against the registry. Each recipe uses a new Compose project and two distinct data volumes. The declared ceiling is one CPU and 1 GiB for the active server. Start one profile at a time. [Compose pull policy](https://docs.docker.com/reference/compose-file/services/#pull_policy)

From the repository root, prepare a private directory outside the checkout. The self-signed CA is dedicated to this recipe. Each server certificate carries the SAN of the expected TCP name: `localhost` on the workstation, or the service name on the project network. The second CA and its client certificate exist only for the refusal cases.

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

Keep both CA keys on the issuing workstation. Compose mounts only the public CA, the chosen server's certificate and key, and the two passwords of that profile. For an isolated client, use a distinct account or a container that receives only the public CA certificate, the `qa_probe` password and, for mTLS, its own key pair. The server volume and key stay with the MySQL service. [Repository PKI policy](../../../docs/engineering/INFRASTRUCTURE_PKI.md) · [OpenSSL req](https://docs.openssl.org/3.0/man1/openssl-req/) · [OpenSSL x509](https://docs.openssl.org/3.0/man1/openssl-x509/)

Compose secrets from files are read-only mounts. Adapt the readability of the mounted files only to the effective MySQL UID of the image. With Docker Desktop and these host directories at `0700`, the server-side QA files below can be made `0444` so the recipe does not depend on UID/GID remapping. CA keys and client keys keep their private mode. [Compose secrets](https://docs.docker.com/reference/compose-file/services/#secrets)

```sh
chmod 0444 "$qa/ca/ca.pem"
for profile in password mtls; do
  chmod 0444 "$qa/$profile/server.pem" "$qa/$profile/server.key" \
    "$qa/$profile/root.password" "$qa/$profile/probe.password"
done
```

## Run the two profiles in turn

The server publishes only `127.0.0.1:${QA_MYSQL_PORT:-13306}` on the host. For the native client, `localhost` with `--protocol=TCP` forces TCP and validates the SAN. A client already on the project network can use the selected service name and port 3306 with no server mount. Any other host needs a private endpoint and a SAN approved by its owner. [MySQL client TLS modes](https://dev.mysql.com/doc/refman/8.4/en/connection-options.html)

The profile SQL runs after the QA account is created, while a new volume initializes and before TCP listens. An existing volume keeps its configuration. [MySQL 8.4 entrypoint](https://github.com/docker-library/mysql/blob/master/8.4/docker-entrypoint.sh)

The helpers below run the checks without prompts and without a password in the client's arguments or environment. The options file and detailed output stay in a private temporary directory that is removed at the end of each check. A dash as the secret selects a deliberately wrong password, distinct from the generated hexadecimal ones. The positive check requires the exact account, an SQL result, a TLS session and an active `require_secure_transport`. Each refusal requires the expected code and an empty SQL output. When the client turns TLS off with the right password, MySQL may answer `1045` from the `REQUIRE SSL` or `REQUIRE X509` check before the global `3159` guard, so positive witnesses bracket that case. [MySQL option files](https://dev.mysql.com/doc/refman/8.4/en/option-files.html) · [MySQL server variables](https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_require_secure_transport)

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

Run the password profile first from the native client, and check that it is stopped before starting mTLS. The `127.0.0.1` alias reaches the same port but matches no SAN of the certificate, which is the wrong-name case.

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

The last positive check must pass again after each series. A generic disconnect, a timeout or an availability failure validates no expected refusal. Keep the profile, the server and TLS versions and the result categories. QA volumes remain available after the stop. [TLS session verification](https://dev.mysql.com/doc/refman/8.4/en/using-encrypted-connections.html)

The [gateway SQL-06 fixture](GATEWAY_FIXTURE.md) prepares fresh schemas and dedicated accounts for the application tests.

## Fresh owned MySQL publication (QA)

Use two private files in the existing tenant registry format. Pass the operator
registry as `--registry` and the registry used at startup by the gateway of
the same installation as `--gateway-registry` (the gateway's `--tenants-file`).
Before reading authentication files, the CLI checks that the selected tenant
has the same namespace, host, port and database in both registries. Each
registry must declare distinct targets for different tenants. The operator's
SQL username must differ from every gateway username on the same configured
host and port. These checks compare the configured hosts without regard to
ASCII case. Verify aliases at the deployment level. Use a dedicated empty
schema and keep other writers and schema administration off it during publication.

The CLI opens only the operator's authentication files. Both TLS profiles
require a password file and verify the server name and certificate chain
against the configured CA. For mTLS, also reference the operator's client
certificate and key. Before publication, the connection verifies that the
server selected the expected operator username.
[Operator account and target requirements](OWNED_PREPARATION.md#compte-opérateur-du-prévol)

Obtain the expected server UUID independently from a trusted administrative
session on the intended server (`SELECT @@GLOBAL.server_uuid`). Assign the
operation, installation and source UUIDs once and retain them with the chosen
format. Use canonical lowercase, hyphenated, non-nil UUIDs.

For an owned source declaration in the gateway registry, set
`storage.owned_source` on the selected MySQL tenant. Replace the example
values with the UUIDs assigned to your source and its expected server UUID.
The tenant ID, database and namespace come from the same registry entry.

```json
{
  "schema_version": 15,
  "server_uuid": "00000000-0000-4000-8000-000000000001",
  "operation_id": "00000000-0000-4000-8000-000000000002",
  "installation_id": "00000000-0000-4000-8000-000000000003",
  "source_id": "00000000-0000-4000-8000-000000000004"
}
```

The format is either 14 or 15. Set `storage.authentication.mode` to
`password` for TLS with a password or `password_and_mtls` for TLS with a
password and client certificate. Both modes require the configured CA and
server name verification. The transport choice is independent of the format.

The operator's registry can omit `owned_source`. If it declares the
descriptor, its values must match the gateway registry exactly. Existing QA
registries that omit it in both files still use the explicit CLI arguments.
When the gateway registry declares it, use the same format and UUIDs in the
arguments below. The CLI checks them before opening a MySQL connection.
For a format 14 destination, set `schema_version` to 14 and pass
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

On success, stdout contains one verified JSON receipt. After a lost receipt,
repeat the command with the same target, format and UUIDs and add
`--verify-only`. This mode refuses an empty schema before installation and
checks for an existing publication in a read-only snapshot on the locked SQL
session. It verifies the manifest, the exact operation anchor, the tenant and
namespace, the initial audit chain, and its projections. The catalogue has
30 tables in format 14 and 35 in format 15. The creation anchor remains
at sequence 2. The initial head at sequence 5 includes the identity,
workload and broker registry genesis events and markers. The other
projections are empty. An exact match returns the same publication head.
An incomplete, foreign or divergent target, or a target that has advanced
beyond initial publication, is refused and preserved.

Physical acceptance of the extended catalogue is `NOT_RUN`. A gateway opens
an owned MySQL tenant as described below; its human and technical routes
remain closed.
[Publication and verification](OWNED_PREPARATION.md#garde-et-publication)

On MySQL 8.4.13 under Docker Desktop ARM64, `prepare-mysql-owned` built from
`38b64857` on 27 November exercised the 12-table and 17-table catalogues
with their initial head at sequence 2. It passed publication and exact replay for format 14 with
password and TLS and format 15 with password and mTLS. Both replays returned
identical receipt bytes and preserved the initial audit head and projections.
The CLI refused a different server UUID, mismatched registry targets and a
foreign nonempty schema without changing the inspected state.
[CLI receipt and separate libtest evidence](OWNED_PREPARATION.md#recettes-physiques)

The operator handles any historical data transfer when changing storage.
A gateway built without MySQL storage refuses this profile, and the offline
diagnostic built without MySQL storage reports
`registry.mysql_owned_unavailable`. A gateway built
with it opens the source through the human source closure, as described in
[Gateway startup on an owned MySQL tenant](#gateway-startup-on-an-owned-mysql-tenant).
A publication or verification receipt covers the operator command only.
Gateway startup, the owner epoch, restoration and SQL-04 through SQL-06
require separate checks.

## Execution account of an owned source

The runtime Store of an owned source connects with its own execution
account, never with the preparation account. Grant it exactly these
privileges, with the schema name written literally (escape `_` and `%`) and
the host restricted to the gateway's address (`192.0.2.10` stands for it):

```sql
GRANT SELECT, INSERT, UPDATE, TRIGGER, EVENT ON `tenant\_a\_audit`.* TO 'gateway_a'@'192.0.2.10';
GRANT SHOW_ROUTINE ON *.* TO 'gateway_a'@'192.0.2.10';
```

Do not grant `DELETE`: the Store never deletes a row and refuses an account
that holds it. The history is append-only, and without `DELETE` a leaked
execution credential cannot remove the tail of the chain, which a replay of
the remaining prefix alone would not reveal. Refusing `DELETE` stops
deletion only: with `UPDATE`, such a credential can still rewrite the chain
consistently, since its links are unkeyed hashes. Signed checkpoints are a
separate gate. TRIGGER and EVENT let the
account see the schema's triggers and events, and SHOW_ROUTINE lets it see
routines. TRIGGER and
EVENT also allow the account to create triggers and events in its schema.
MySQL 8.4 enables binary logging by default, and then refuses trigger
creation to an account without `SUPER` (error 1419) while
`log_bin_trust_function_creators` keeps its default `0`. Keep it at `0` in
production; only the disposable recipe server sets it to `1`, for its
fixture trigger.
The Store detects a foreign one only when it opens the source, so harden the
account: restrict its host to the gateway's address, keep its password and
client key private to the gateway, never reuse it elsewhere and, where your
MySQL deployment provides it, audit DDL on the schema. The Store refuses
the account if it has `DELETE`, an active role, a `REVOKE`, a grant option,
a wildcard or second schema grant, a table, column or routine grant, any
other global privilege or a DDL privilege such as `CREATE`. Only the
preparation account holds table, index and catalogue DDL. Use `REQUIRE SSL` for the password profile and `REQUIRE X509` for
the mTLS profile.

At each opening, on the dedicated session that holds the source lock, the
Store checks these grants, the exact catalogue of the selected format and
the absence of any trigger, event, routine or partition in the schema. It
then replays the whole chain and compares its creation anchor with the
configured source. An owned MySQL tenant has no runner Review binding and
no egress policy yet: `runner_review_bindings` and, in format 15, the five
`egress_policy_*` tables must be empty, and a Review authority event other
than an incarnation or an egress event in the chain is refused. A failed check
writes nothing and the source stays closed.

The opening verifies the whole chain and every projection table, outside
any owner epoch, within 120 seconds. Later operations of the same Store
verify only their delta within the 8-second budget: under the source lock,
the audit state row and the last row must still be exactly the head that
this Store verified and committed, only the rows it appended since are
replayed, and the projections are finished in memory. Any other change of
the head, the last row or the payload bytes is refused with
`OwnedSnapshotChanged` and closes the epoch.

Published limits of this verification:

- An in-place change of an older row or projection by another session with
  DML rights is not seen by the open Store. The next opening refuses it.
- A grant, trigger, event or routine added after an opening is seen only by
  the next opening.
- A restored older copy of the schema on the same server UUID is not
  detected: V1 keeps no verified-head witness outside the base.

The dedicated session waits at most 8 seconds for an outside row or
metadata lock. When an operation is cancelled or the Store drops the session,
the Store sends `COM_QUIT` within 2 seconds and closes the socket. The
server then rolls back any open transaction and releases the source lock. A
deadlock, a lock wait timeout, a lost or killed session and an uncertain
commit close the epoch. The same Store then refuses every operation without
opening a new session. A new Store must reopen and verify the source.

Each opening of the source by the retained owner of its human source closure
records a Review incarnation: an event of kind
`control.review_authority.incarnation` carrying the same `SourceIncarnationV1`
record as a native SQLite tenant Store, with the closure, its digest, the
public configuration digest and the owner incarnation. The first one chains to the creation anchor at sequence 2, and each
later one to its predecessor and to the audit head it extends. A replay with
the same operation returns the same receipt, and a stale expected revision is
refused without effect. `review_authority_meta` stays empty until the first
incarnation. It then holds one row: the anchor and latest incarnation
receipts, the revision and the authority recalculated from the chain, as
canonical JSON with its domain-separated SHA-256
(`ai-guard:mysql-review-authority-projection:v1`). The Store compares this row with the
replayed chain at each opening and in each write transaction. The operator
`--verify-chain` check applies the opening's checks: this exact row
comparison, the empty `runner_review_bindings` and `egress_policy_*` tables,
and the refusal of a control event kind that an owned MySQL tenant does not
support.

The Store recipe `tests/mysql_owned_runtime.rs` exercises these rules on two
fresh schemas, format 14 with password and TLS, then format 15 with password
and mTLS. Its private JSON configuration names the loopback endpoint, the
expected server UUID, the CA, the preparation and execution accounts of each
profile, an execution account that also holds `CREATE`, a client certificate
from another CA, a witness schema and a fixture account. The accounts of
the recipe hold exactly:

| Account | Privileges | Scope |
|---|---|---|
| Preparation (`operator`) | Table, index and catalogue DDL, DML; for the History oracle of `OWNED_PREPARATION.md` only, also `DELETE` | Its disposable schema |
| Execution (`runtime`) | `SELECT`, `INSERT`, `UPDATE`, `TRIGGER`, `EVENT`, global `SHOW_ROUTINE`, never `DELETE` | Its schema |
| Over-privileged execution | The execution grants plus `CREATE`, to be refused | Its schema |
| Fixture (`admin`) | `CONNECTION_ADMIN`, and `SELECT`, `UPDATE`, `TRIGGER` on the two schemas (MySQL grants on a table only once it exists) | The two disposable schemas |

These fixture grants are recipe-only and never part of an installation. The
fixture account ends the dedicated session, plants a foreign trigger and
makes the Review projection diverge, which both the opening and
`--verify-chain` must refuse. MySQL 8.4 enables binary logging by default,
so the disposable server's administrator sets
`log_bin_trust_function_creators = 1` for the fixture trigger; this setting
is recipe-only too. Each recipe publishes its own fresh source: drop and
recreate both schemas between recipes.

```sh
export AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG="$QA_MYSQL_PRIVATE_DIR/runtime-qa.json"
cargo test --locked --offline --test mysql_owned_runtime -- \
  --ignored --exact owned_runtime_store_reopens_extends_and_closes_its_epoch --test-threads=1
# After recreating both schemas:
cargo test --locked --offline --test mysql_owned_runtime -- --ignored --exact \
  owned_startup::owned_human_startup_opens_the_mysql_source_and_records_its_incarnation --test-threads=1
# After recreating both schemas again:
cargo test --locked --offline --bin agentsandbox -- --ignored --exact \
  gateway_config::human_sources::tests::mysql_gateway::owned_gateway_starts_on_a_fresh_mysql_tenant_with_its_technical_routes_closed \
  --test-threads=1
```

This recipe covers the Store and the opening of the source by the retained
owner of a human source closure (`owned_startup`). The gateway startup below
has its own recipe and verdict in `docs/engineering/`.

## Gateway startup on an owned MySQL tenant

In `owned_sources` mode, the gateway opens an owned MySQL tenant from three
private inputs that must agree:

- the tenant registry entry, with `storage.owned_source` and **without**
  `runner_token_file` or `viewer_token_file`. An owned MySQL tenant has no
  runner/viewer credential; declaring one is refused
  (`registry.mysql_owned_technical_credential`). Every other tenant keeps
  both key files;
- the human source closure, whose `mysql_sources` entry binds the tenant,
  source, installation, namespace, format, server UUID, canonical schema,
  host, port and the creation anchor receipt at sequence 2;
- the credential envelope, given with `--human-credentials-envelope`
  exactly when the union also holds a SQLite tenant. Without it, startup is
  refused with `owned_envelope_required`. A union of owned MySQL tenants
  only has no envelope, and the option is then refused with
  `owned_envelope_refused`.

A registry entry that declares `storage.owned_source` is refused outside
`owned_sources` mode, and in that mode every MySQL tenant must declare it.

Before any connection, the gateway compares the registry with the closure;
any difference refuses startup. The retained owner then opens the Store,
which proves the grants, the catalogue and the whole chain, compares its
anchor with the closure and records a Review incarnation under the owner's
write epoch.

On such a tenant, these routes are closed, fail-closed:

| Route family | Behaviour |
|---|---|
| Runner and viewer routes | Closed: the tenant has no runner/viewer credential. A bearer that is not a local human credential gets `503 identity_unavailable`, as in any owned union, and so does an unknown local human credential on these routes. |
| Human routes of this tenant | Closed until MySQL human reads land: no local human credential of this tenant is discovered. An unknown local human credential gets `401 credential_invalid`, and a request without a bearer gets `401 authentication_required`. |
| Owned OIDC | Supported alongside owned MySQL tenants (`owned_mysql_oidc_unavailable` startup refusal lifted; OIDC profile, context authorization, resources, and events dispatch to `TenantStore::Mysql`). |
| Kubernetes V2 sessions (owned MySQL formats 14/15) | Supported via `MysqlAuditStore` deterministic event-sourced ledger (`control.kubernetes.session.mysql.*` in ACID `ai_guard_audit_event`, zero runtime DDL, enforcing quotas, replay idempotency, UID uniqueness, and terminal-before-settlement). |
| Owned maintenance commands (`human-sources` fresh, review binding, activation, broker identity) | Refused before any effect with `owned_mysql_maintenance_unavailable`. |
| Workload, relay retention and other SQLite-only policies | Refused at registry validation, as before. |

The SQLite tenants of the same union keep their routes and credentials.

## What this preflight does not cover

The connection preflight verifies the server, accounts and certificates. Gateway startup with each profile, the refusal of a wrong password, CA, server name or client certificate with no business audit row, and the SQL-04 to SQL-06 application scenarios have separate verdicts in `docs/engineering/`. An expired client certificate is not issued by the helpers above: issue one with a validity window in the past (for example with `openssl ca -startdate/-enddate`) in a private directory when that case is needed.
