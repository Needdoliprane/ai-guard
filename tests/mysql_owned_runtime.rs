#![cfg(feature = "mysql-storage")]
//! Physical G06 recipe for the MySQL owned runtime Store. Ignored by default:
//! it requires a disposable MySQL 8.4 server and two fresh dedicated schemas,
//! one per owned format, with separate preparation and execution accounts.
//!
//! `AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG` names a private JSON file. Secret
//! values stay in the private files it references and never reach the output.
//! This recipe covers the Store. The gateway, the CLI and the nominative human
//! path have their own recipe.

use agentsandbox::{
    model::{Event, StoredEvent},
    mysql_storage::{
        MysqlClientIdentity, MysqlCredentials, MysqlEndpoint, MysqlOwnedPreparationRequest,
        audit::{MysqlAuditStore, OwnedSnapshotChanged},
        is_transport_failure, publish_owned_fresh_source, verify_owned_audit_chain,
    },
    redaction::Redactor,
};
use anyhow::{Context, Result, ensure};
use mysql_async::{ClientIdentity, Conn, OptsBuilder, SslOpts, prelude::Queryable};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    host: String,
    port: u16,
    server_uuid: Uuid,
    ca_file: PathBuf,
    /// Fixture account allowed to end another session (CONNECTION_ADMIN only).
    admin: Account,
    /// Client certificate issued by a CA that the server does not trust.
    foreign_client: ClientFiles,
    /// A separate schema that neither runtime account can reach.
    witness_database: String,
    profiles: Vec<Profile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema_version: u16,
    tenant_id: String,
    database: String,
    namespace: Uuid,
    operator: Account,
    runtime: Account,
    /// An execution account that also holds a preparation privilege.
    overprivileged: Account,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    username: String,
    password_file: PathBuf,
    client: Option<ClientFiles>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientFiles {
    cert_file: PathBuf,
    key_file: PathBuf,
}

#[derive(Clone)]
struct Material {
    password: String,
    ca: Vec<u8>,
    client: Option<(Vec<u8>, Vec<u8>)>,
}

#[derive(Clone, Copy)]
struct Ids {
    operation: Uuid,
    installation: Uuid,
    source: Uuid,
}

fn private(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let facts = std::fs::symlink_metadata(path).context("QA reference unavailable")?;
    ensure!(
        facts.is_file() && facts.mode() & 0o077 == 0,
        "QA reference must be a private regular file"
    );
    std::fs::read(path).context("QA reference unreadable")
}

impl Config {
    fn load() -> Result<(Self, PathBuf)> {
        let path = PathBuf::from(
            std::env::var_os("AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG")
                .context("AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG required")?,
        );
        let config: Self = serde_json::from_slice(&private(&path)?)?;
        let base = path.parent().context("QA config directory")?.to_owned();
        ensure!(
            config.host == "localhost" && !config.server_uuid.is_nil(),
            "QA requires the loopback name covered by the server certificate"
        );
        ensure!(
            config
                .profiles
                .iter()
                .map(|p| p.schema_version)
                .collect::<Vec<_>>()
                == [14, 15],
            "QA requires the 14/TLS profile then the 15/mTLS profile"
        );
        Ok((config, base))
    }

    fn material(&self, base: &Path, account: &Account) -> Result<Material> {
        let password = String::from_utf8(private(&base.join(&account.password_file))?)?;
        let client = account
            .client
            .as_ref()
            .map(|files| self.client(base, files))
            .transpose()?;
        Ok(Material {
            password: password.trim_end_matches(['\r', '\n']).to_owned(),
            ca: private(&base.join(&self.ca_file))?,
            client,
        })
    }

    fn client(&self, base: &Path, files: &ClientFiles) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok((
            private(&base.join(&files.cert_file))?,
            private(&base.join(&files.key_file))?,
        ))
    }

    fn endpoint<'a>(&'a self, database: &'a str, username: &'a str) -> MysqlEndpoint<'a> {
        MysqlEndpoint {
            host: &self.host,
            port: self.port,
            database,
            username,
        }
    }

    fn request<'a>(&self, profile: &'a Profile, ids: Ids) -> MysqlOwnedPreparationRequest<'a> {
        MysqlOwnedPreparationRequest {
            tenant_id: &profile.tenant_id,
            namespace_id: profile.namespace,
            schema_version: profile.schema_version,
            server_uuid: self.server_uuid,
            operation_id: ids.operation,
            installation_id: ids.installation,
            source_id: ids.source,
        }
    }

    fn runtime_store(
        &self,
        profile: &Profile,
        material: &Material,
        ids: Ids,
    ) -> Result<MysqlAuditStore> {
        self.store_as(profile, &profile.runtime.username, material, ids)
    }

    fn store_as(
        &self,
        profile: &Profile,
        username: &str,
        material: &Material,
        ids: Ids,
    ) -> Result<MysqlAuditStore> {
        MysqlAuditStore::new(
            self.endpoint(&profile.database, username),
            material.credentials(),
            &profile.tenant_id,
            profile.namespace,
            Redactor::new(vec![material.password.clone()]),
            10_000,
        )?
        .with_owned_source(self.request(profile, ids))
    }

    /// A direct fixture connection, outside the Store under test.
    async fn fixture(
        &self,
        database: Option<&str>,
        username: &str,
        material: &Material,
    ) -> Result<Conn> {
        let mut tls = SslOpts::default()
            .with_disable_built_in_roots(true)
            .with_root_certs(vec![material.ca.clone().into()]);
        if let Some((cert, key)) = &material.client {
            tls = tls.with_client_identity(Some(ClientIdentity::new(
                cert.clone().into(),
                key.clone().into(),
            )));
        }
        let options = OptsBuilder::default()
            .ip_or_hostname(self.host.as_str())
            .tcp_port(self.port)
            .db_name(database)
            .user(Some(username))
            .pass(Some(material.password.as_str()))
            .prefer_socket(false)
            .ssl_opts(Some(tls));
        tokio::time::timeout(Duration::from_secs(10), Conn::new(options))
            .await
            .context("fixture connection timed out")?
            .map_err(|error| anyhow::anyhow!("fixture connection failed: {}", server_code(&error)))
    }
}

impl Material {
    fn credentials(&self) -> MysqlCredentials<'_> {
        MysqlCredentials {
            password: &self.password,
            ca_pem: &self.ca,
            client_identity: self.client.as_ref().map(|(cert, key)| MysqlClientIdentity {
                certificate_chain_pem: cert,
                private_key_pem: key,
            }),
        }
    }
}

fn server_code(error: &mysql_async::Error) -> String {
    match error {
        mysql_async::Error::Server(server) => format!("server code {}", server.code),
        _ => "transport".into(),
    }
}

/// Only fixed classes reach the test log, never driver or server text.
fn classify(error: &anyhow::Error) -> &'static str {
    if is_transport_failure(error) {
        return "transport_or_timeout";
    }
    let text = format!("{error:#}");
    for (needle, class) in [
        ("server code 1045", "access_denied_1045"),
        (
            "execution account requires exactly",
            "runtime_grants_refused",
        ),
        (
            "unexpected MySQL owned preparation objects",
            "foreign_objects",
        ),
        ("already held", "lock_already_held"),
        ("fresh anchor differs", "anchor_differs"),
        ("session is unavailable", "epoch_closed"),
        ("differs from the locked target", "lock_lost"),
        ("conflicts with durable content or state", "conflict"),
        ("Review authority projection differs", "review_projection"),
        ("server code", "other_server_code"),
    ] {
        if text.contains(needle) {
            return class;
        }
    }
    "unclassified"
}

fn lock_name(server: Uuid, schema: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"ai-guard:owned-mysql-source:v1\0");
    digest.update(server.as_bytes());
    digest.update(schema.as_bytes());
    hex::encode(digest.finalize())
}

async fn lock_holder(conn: &mut Conn, name: &str) -> Result<Option<u64>> {
    Ok(conn
        .exec_first::<Option<u64>, _, _>("SELECT IS_USED_LOCK(?)", (name,))
        .await?
        .flatten())
}

async fn wait_released(conn: &mut Conn, name: &str, bound: Duration) -> Result<Duration> {
    let started = Instant::now();
    while lock_holder(conn, name).await?.is_some() {
        ensure!(
            started.elapsed() < bound,
            "the dedicated session kept the owned lock beyond {bound:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(started.elapsed())
}

async fn witness_rows(conn: &mut Conn, database: &str) -> Result<Vec<(i64, String)>> {
    ensure!(
        database
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit()),
        "invalid witness database name"
    );
    Ok(conn
        .query(format!(
            "SELECT id, v FROM `{database}`.sentinel ORDER BY id"
        ))
        .await?)
}

fn qa_event(kind: &str) -> Event {
    let mut event = Event::new(kind);
    event.source = "qa".into();
    event
}

fn same_receipt(left: &StoredEvent, right: &StoredEvent) -> bool {
    left.seq == right.seq
        && left.hash == right.hash
        && left.prev_hash == right.prev_hash
        && left.received_at == right.received_at
        && left.event.id == right.event.id
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a disposable MySQL 8.4 server with fresh owned 14/TLS and 15/mTLS schemas"]
async fn owned_runtime_store_reopens_extends_and_closes_its_epoch() -> Result<()> {
    let (config, base) = Config::load()?;
    let admin = config.material(&base, &config.admin)?;
    let mut admin_conn = config.fixture(None, &config.admin.username, &admin).await?;
    let first_operator = config.material(&base, &config.profiles[0].operator)?;
    let mut witness = config
        .fixture(None, &config.profiles[0].operator.username, &first_operator)
        .await?;
    let witness_before = witness_rows(&mut witness, &config.witness_database).await?;

    for profile in &config.profiles {
        let version = profile.schema_version;
        let mtls = version == 15;
        let operator = config.material(&base, &profile.operator)?;
        let runtime = config.material(&base, &profile.runtime)?;
        ensure!(
            operator.client.is_some() == mtls && runtime.client.is_some() == mtls,
            "format 14 uses password and TLS, format 15 password and mTLS"
        );
        let ids = Ids {
            operation: Uuid::new_v4(),
            installation: Uuid::new_v4(),
            source: Uuid::new_v4(),
        };
        let lock = lock_name(config.server_uuid, &profile.database);
        let step = |text: &str| eprintln!("[{version}] {text}");

        // 1. Publication by the preparation account on the fresh schema.
        let published = publish_owned_fresh_source(
            config.endpoint(&profile.database, &profile.operator.username),
            operator.credentials(),
            config.request(profile, ids),
        )
        .await
        .context("fresh owned publication")?;
        ensure!(
            published.target_schema_version == version && published.head_seq == 5,
            "the fresh owned prefix holds the origin and three control geneses"
        );
        step(&format!(
            "published head_seq=5 tls={}",
            published.tls_version
        ));

        // 2. Credential refusals happen before any admission or effect.
        let wrong = Material {
            password: format!("{}x", runtime.password),
            ..runtime.clone()
        };
        let refused = config
            .runtime_store(profile, &wrong, ids)?
            .verify_control_projections()
            .await
            .expect_err("a wrong password must be refused");
        ensure!(
            classify(&refused) == "access_denied_1045",
            "wrong password: {}",
            classify(&refused)
        );
        step("wrong password refused: access_denied_1045");
        if mtls {
            let foreign = Material {
                client: Some(config.client(&base, &config.foreign_client)?),
                ..runtime.clone()
            };
            let refused = config
                .runtime_store(profile, &foreign, ids)?
                .verify_control_projections()
                .await
                .expect_err("a certificate from an untrusted CA must be refused");
            ensure!(
                classify(&refused) == "transport_or_timeout",
                "foreign CA: {}",
                classify(&refused)
            );
            let absent = Material {
                client: None,
                ..runtime.clone()
            };
            let refused = config
                .runtime_store(profile, &absent, ids)?
                .verify_control_projections()
                .await
                .expect_err("REQUIRE X509 must refuse a session without a certificate");
            ensure!(
                classify(&refused) == "access_denied_1045",
                "absent certificate: {}",
                classify(&refused)
            );
            step("foreign CA refused in TLS; absent certificate refused: access_denied_1045");
        }

        // 3. Source refusal: another installation identity for the same schema.
        let foreign_source = Ids {
            installation: Uuid::new_v4(),
            ..ids
        };
        let refused = config
            .runtime_store(profile, &runtime, foreign_source)?
            .verify_control_projections()
            .await
            .expect_err("another installation must not open this source");
        ensure!(
            classify(&refused) == "anchor_differs",
            "foreign source: {}",
            classify(&refused)
        );
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        step("foreign installation refused: anchor_differs");

        // 3b. An execution account that also holds a DDL privilege is refused.
        let overprivileged = config.material(&base, &profile.overprivileged)?;
        let refused = config
            .store_as(
                profile,
                &profile.overprivileged.username,
                &overprivileged,
                ids,
            )?
            .verify_control_projections()
            .await
            .expect_err("an execution account with DDL must not open the source");
        ensure!(
            classify(&refused) == "runtime_grants_refused",
            "overprivileged account: {}",
            classify(&refused)
        );
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        step("execution account holding CREATE refused: runtime_grants_refused");

        // 4. Startup under the execution account retains the session and its lock.
        let store = config.runtime_store(profile, &runtime, ids)?;
        let head = store.verify_control_projections().await?;
        ensure!(
            head.seq == 5 && head.hash == published.head_hash,
            "startup head differs from publication"
        );
        ensure!(
            lock_holder(&mut admin_conn, &lock).await?.is_some(),
            "the started Store must hold the owned lock"
        );
        let rival = config
            .runtime_store(profile, &runtime, ids)?
            .verify_control_projections()
            .await
            .expect_err("a second Store must not open a held source");
        ensure!(
            classify(&rival) == "lock_already_held",
            "rival: {}",
            classify(&rival)
        );
        step("startup verified at seq 5; rival Store refused: lock_already_held");

        // 4b. A retained owner records this opening as a Review incarnation;
        // an exact replay after a lost acknowledgement returns the same receipt.
        let anchor = store.owned_authority_state().await?;
        let installation =
            owned_startup::Installation::new(&config, profile, ids, &anchor.anchor_hash, |_| {})?;
        let owner = installation.owner()?;
        let token = owner.mysql_source_token(ids.source)?;
        let operation = Uuid::new_v4();
        let epoch = owner.try_write_epoch()?;
        let first_opening = store
            .append_owned_incarnation(&epoch, &token, operation, 0)
            .await?;
        ensure!(
            first_opening.revision == 1 && first_opening.seq == 6 && !first_opening.replayed,
            "the first incarnation must follow the fresh prefix"
        );
        let replayed = store
            .append_owned_incarnation(&epoch, &token, operation, 0)
            .await?;
        drop(epoch);
        ensure!(
            replayed.replayed
                && replayed.seq == first_opening.seq
                && replayed.hash == first_opening.hash,
            "the incarnation replay returned another receipt"
        );
        ensure!(store.owned_incarnation_revision().await? == 1);
        step("Review incarnation 1 at seq 6, exact replay identical");

        // 5. First action and its exact replay.
        let event = qa_event("qa.g06.owned.first");
        let first = store.append(event.clone()).await?;
        ensure!(
            first.seq == 7 && first.event.id == event.id && first.prev_hash == first_opening.hash
        );
        let replay = store.append(event.clone()).await?;
        ensure!(
            same_receipt(&first, &replay),
            "replay returned another receipt"
        );
        ensure!(store.head().await? == 7);
        drop(store);
        drop((token, owner));
        let released = wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        step(&format!(
            "first event seq 7, replay identical; lock released {released:?} after drop"
        ));

        // 6. Reopen the same base: same anchor, same receipt, a second
        // incarnation, a refused stale incarnation, then extension.
        let store = config.runtime_store(profile, &runtime, ids)?;
        let head = store.verify_control_projections().await?;
        ensure!(
            head.seq == 7 && head.hash == first.hash,
            "reopen head differs"
        );
        ensure!(store.owned_incarnation_revision().await? == 1);
        let replay = store.append(event.clone()).await?;
        ensure!(
            same_receipt(&first, &replay),
            "replay after reopen returned another receipt"
        );
        let owner = installation.owner()?;
        let token = owner.mysql_source_token(ids.source)?;
        let epoch = owner.try_write_epoch()?;
        let second_opening = store
            .append_owned_incarnation(&epoch, &token, Uuid::new_v4(), 1)
            .await?;
        ensure!(
            second_opening.revision == 2 && second_opening.seq == 8,
            "the second incarnation must follow the reopened head"
        );
        let stale = store
            .append_owned_incarnation(&epoch, &token, Uuid::new_v4(), 1)
            .await
            .expect_err("a stale expected revision must be refused");
        drop((epoch, token, owner));
        ensure!(
            classify(&stale) == "conflict" && store.head().await? == 8,
            "stale incarnation: {}",
            classify(&stale)
        );
        let second = store.append(qa_event("qa.g06.owned.second")).await?;
        ensure!(
            second.seq == 9 && second.prev_hash == second_opening.hash,
            "extension does not follow the head"
        );
        step(
            "reopened at seq 7, incarnation 2 at seq 8, stale incarnation refused, extension seq 9",
        );

        // 7. Epoch loss: end the dedicated session from a fixture account.
        let holder = lock_holder(&mut admin_conn, &lock)
            .await?
            .context("the reopened Store must hold the owned lock")?;
        admin_conn.query_drop(format!("KILL {holder}")).await?;
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        let lost = store
            .append(qa_event("qa.g06.owned.after-loss"))
            .await
            .expect_err("a write after the session loss must be refused");
        let closed = store.head().await.expect_err("the epoch stays closed");
        ensure!(
            classify(&closed) == "epoch_closed",
            "after loss: write {}, read {}",
            classify(&lost),
            classify(&closed)
        );
        drop(store);
        step(&format!(
            "session killed; write refused ({}), epoch closed",
            classify(&lost)
        ));

        // 8. Cancellation while an outside session holds the audit state row.
        let store = config.runtime_store(profile, &runtime, ids)?;
        let head = store.verify_control_projections().await?;
        ensure!(
            head.seq == 9 && head.hash == second.hash,
            "loss changed the chain"
        );
        ensure!(store.owned_incarnation_revision().await? == 2);
        let mut blocker = config
            .fixture(Some(&profile.database), &profile.runtime.username, &runtime)
            .await?;
        blocker.query_drop("START TRANSACTION").await?;
        blocker
            .query_drop("SELECT head_seq FROM ai_guard_audit_state WHERE singleton=1 FOR UPDATE")
            .await?;
        let cancelled = tokio::time::timeout(
            Duration::from_millis(1_500),
            store.append(qa_event("qa.g06.owned.cancelled")),
        )
        .await;
        ensure!(
            cancelled.is_err(),
            "the write must still wait on the outside row lock"
        );
        let released = wait_released(&mut admin_conn, &lock, Duration::from_secs(20)).await?;
        blocker.query_drop("ROLLBACK").await?;
        blocker.disconnect().await?;
        let closed = store
            .head()
            .await
            .expect_err("a cancelled session closes the epoch");
        ensure!(
            classify(&closed) == "epoch_closed",
            "after cancellation: {}",
            classify(&closed)
        );
        drop(store);
        step(&format!(
            "write cancelled under an outside row lock; lock released {released:?} while that lock was held"
        ));

        // 9. Final reopen and independent History verification.
        let store = config.runtime_store(profile, &runtime, ids)?;
        let head = store.verify_control_projections().await?;
        ensure!(
            head.seq == 9 && head.hash == second.hash,
            "cancellation changed the chain"
        );
        drop(store);
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        let chain = verify_owned_audit_chain(
            config.endpoint(&profile.database, &profile.operator.username),
            operator.credentials(),
            config.request(profile, ids),
        )
        .await
        .context("History verification by the preparation account")?;
        ensure!(chain.head_seq == 9 && chain.head_hash == second.hash);
        step("History verified at seq 9 by the preparation account");

        // 10. A foreign trigger, visible to the execution account, blocks the
        // opening without any write. Removing it restores the same head.
        let trigger = format!(
            "CREATE TRIGGER `{}`.qa_g06_foreign BEFORE INSERT ON `{}`.ai_guard_audit_event \
             FOR EACH ROW SET @qa_g06_foreign = 1",
            profile.database, profile.database
        );
        admin_conn.query_drop(trigger).await?;
        let refused = config
            .runtime_store(profile, &runtime, ids)?
            .verify_control_projections()
            .await
            .expect_err("a foreign trigger must block the opening");
        admin_conn
            .query_drop(format!(
                "DROP TRIGGER `{}`.qa_g06_foreign",
                profile.database
            ))
            .await?;
        ensure!(
            classify(&refused) == "foreign_objects",
            "foreign trigger: {}",
            classify(&refused)
        );
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        let store = config.runtime_store(profile, &runtime, ids)?;
        let head = store.verify_control_projections().await?;
        ensure!(
            head.seq == 9 && head.hash == second.hash,
            "the refusal changed the chain"
        );
        drop(store);
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        step("foreign trigger refused: foreign_objects; head unchanged after its removal");

        // 11. A Review projection that differs from the chain blocks both the
        // opening and the operator History check; restoring it reopens.
        let tamper = |delta: &str| {
            format!(
                "UPDATE `{}`.review_authority_meta \
                 SET incarnation_revision = incarnation_revision {delta} WHERE singleton = 1",
                profile.database
            )
        };
        admin_conn.query_drop(tamper("+ 1")).await?;
        let refused = config
            .runtime_store(profile, &runtime, ids)?
            .verify_control_projections()
            .await
            .expect_err("a divergent Review projection must block the opening");
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        let history = verify_owned_audit_chain(
            config.endpoint(&profile.database, &profile.operator.username),
            operator.credentials(),
            config.request(profile, ids),
        )
        .await
        .err()
        .context("a divergent Review projection must fail the History check")?;
        admin_conn.query_drop(tamper("- 1")).await?;
        ensure!(
            classify(&refused) == "review_projection" && classify(&history) == "review_projection",
            "divergent Review projection: opening {}, History {}",
            classify(&refused),
            classify(&history)
        );
        let chain = verify_owned_audit_chain(
            config.endpoint(&profile.database, &profile.operator.username),
            operator.credentials(),
            config.request(profile, ids),
        )
        .await?;
        ensure!(chain.head_seq == 9 && chain.head_hash == second.hash);
        step("divergent Review projection refused by the opening and by History; restored");

        // 12. After its full opening, the Store verifies only its delta under
        // the owned lock. A head changed by another session closes the epoch;
        // an in-place change of an older row is found by the next opening.
        let changed = |error: &anyhow::Error| {
            error
                .chain()
                .any(|cause| cause.is::<OwnedSnapshotChanged>())
        };
        let state = |delta: &str| {
            format!(
                "UPDATE `{}`.ai_guard_audit_state SET payload_bytes = payload_bytes {delta} \
                 WHERE singleton = 1",
                profile.database
            )
        };
        let store = config.runtime_store(profile, &runtime, ids)?;
        ensure!(store.verify_control_projections().await?.seq == 9);
        ensure!(store.head().await? == 9 && store.head().await? == 9);
        admin_conn.query_drop(state("+ 1")).await?;
        let refused = store
            .head()
            .await
            .expect_err("a head changed by another session must be refused");
        let closed = store
            .head()
            .await
            .expect_err("the closed epoch must refuse without a new session");
        admin_conn.query_drop(state("- 1")).await?;
        ensure!(
            changed(&refused) && classify(&closed) == "epoch_closed",
            "changed head: {}, then {}",
            classify(&refused),
            classify(&closed)
        );
        drop(store);
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        step("delta reads at seq 9; a head changed by another session closed the epoch");

        let received: Vec<u8> = admin_conn
            .query_first(format!(
                "SELECT received_at FROM `{}`.ai_guard_audit_event WHERE seq = 7",
                profile.database
            ))
            .await?
            .context("event 7 is missing")?;
        let mut altered = received.clone();
        let last = altered.len() - 2;
        altered[last] = if altered[last] == b'1' { b'2' } else { b'1' };
        let rewrite = |value: &[u8]| {
            format!(
                "UPDATE `{}`.ai_guard_audit_event SET received_at = X'{}' WHERE seq = 7",
                profile.database,
                hex::encode(value)
            )
        };
        let store = config.runtime_store(profile, &runtime, ids)?;
        ensure!(store.verify_control_projections().await?.seq == 9);
        admin_conn.query_drop(rewrite(&altered)).await?;
        let live = store.head().await;
        drop(store);
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        let reopened = config
            .runtime_store(profile, &runtime, ids)?
            .verify_control_projections()
            .await;
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        admin_conn.query_drop(rewrite(&received)).await?;
        ensure!(
            live.as_ref().is_ok_and(|seq| *seq == 9),
            "the live Store verifies only its delta"
        );
        let refused = reopened
            .err()
            .context("the next opening must find the in-place change")?;
        ensure!(
            format!("{refused:#}").contains("chain mismatch"),
            "in-place change at reopening: {}",
            classify(&refused)
        );
        let store = config.runtime_store(profile, &runtime, ids)?;
        ensure!(store.verify_control_projections().await?.seq == 9);
        drop(store);
        wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
        step(
            "in-place change of seq 7 unseen by the live Store, refused by the next opening; restored",
        );
    }

    ensure!(
        witness_rows(&mut witness, &config.witness_database).await? == witness_before,
        "the witness schema changed"
    );
    witness.disconnect().await?;
    admin_conn.disconnect().await?;
    eprintln!("witness schema unchanged");
    Ok(())
}

/// A long chain still reopens: the opening verifies it in full within its
/// own bound, and each later append verifies only its delta within the
/// operation budget. `AI_GUARD_MYSQL_OWNED_SCALE_EVENTS` sets the number of
/// 30 KiB events (default 2048, about 60 MiB); the format 14 profile is used
/// on a fresh schema.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a disposable MySQL 8.4 server with a fresh owned 14/TLS schema"]
async fn owned_store_reopens_a_long_chain_within_its_opening_bound() -> Result<()> {
    use agentsandbox::mysql_storage::audit::{DEADLINE, OPENING_DEADLINE};
    let (config, base) = Config::load()?;
    let profile = &config.profiles[0];
    let events: usize = std::env::var("AI_GUARD_MYSQL_OWNED_SCALE_EVENTS")
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(2048);
    let operator = config.material(&base, &profile.operator)?;
    let runtime = config.material(&base, &profile.runtime)?;
    let ids = Ids {
        operation: Uuid::new_v4(),
        installation: Uuid::new_v4(),
        source: Uuid::new_v4(),
    };
    publish_owned_fresh_source(
        config.endpoint(&profile.database, &profile.operator.username),
        operator.credentials(),
        config.request(profile, ids),
    )
    .await?;
    let filler = "x".repeat(30 * 1024);
    let store = config.runtime_store(profile, &runtime, ids)?;
    let started = Instant::now();
    store.verify_control_projections().await?;
    let first_opening = started.elapsed();
    let mut slowest = Duration::ZERO;
    let filling = Instant::now();
    for index in 0..events {
        let mut event = qa_event("qa.g06.owned.scale");
        event.data = serde_json::json!({"index": index, "filler": filler});
        let one = Instant::now();
        store.append(event).await?;
        slowest = slowest.max(one.elapsed());
    }
    let filled = filling.elapsed();
    let head = store.head().await?;
    drop(store);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let store = config.runtime_store(profile, &runtime, ids)?;
    let reopening = Instant::now();
    let reopened = store.verify_control_projections().await?;
    let opening = reopening.elapsed();
    let one = Instant::now();
    store.append(qa_event("qa.g06.owned.after")).await?;
    let delta = one.elapsed();
    drop(store);
    eprintln!(
        "[scale] {events} events of 30 KiB: first opening {first_opening:?}, fill {filled:?} \
         (slowest append {slowest:?}), head {head}, reopening of the whole chain {opening:?}, \
         next append {delta:?}; bounds: opening {OPENING_DEADLINE:?}, operation {DEADLINE:?}"
    );
    ensure!(reopened.seq == head && head >= 5 + events as i64);
    ensure!(opening < OPENING_DEADLINE && slowest < DEADLINE && delta < DEADLINE);
    Ok(())
}

mod owned_startup {
    //! The human source owner opens an owned MySQL tenant source from its
    //! retained closure and records the Review incarnation of each opening.
    use super::*;
    use agentsandbox::{
        control_fs::PrivateFile,
        human_authority::{
            HumanAuthorityClosureV1, HumanAuthorityConfigurationV1, HumanAuthorityFailure,
            HumanAuthorityMarkerReceiptV1, HumanConfigurationFileKindV1, HumanConfigurationFileV1,
            HumanMysqlSourceDescriptorV1, HumanSourcesConfigurationV1, HumanStorageProfileV1,
            MAX_HUMAN_MANIFEST_BYTES, MysqlSourceBindingV1, OwnedHumanSources,
            startup::{
                HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
                observe_human_storage_binding,
            },
        },
        tenant_store::MysqlTenant,
    };
    use std::{collections::BTreeMap, os::unix::fs::OpenOptionsExt, sync::Arc};

    fn private_write(path: &Path, bytes: &[u8]) -> Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }

    pub(super) struct Installation {
        _root: tempfile::TempDir,
        manifest: PathBuf,
        control: PathBuf,
        descriptor: HumanMysqlSourceDescriptorV1,
        configuration: HumanAuthorityConfigurationV1,
    }

    impl Installation {
        /// One closure with a single MySQL source; `mutate` alters the
        /// descriptor before the digest is computed.
        pub(super) fn new(
            config: &Config,
            profile: &Profile,
            ids: Ids,
            anchor_hash: &str,
            mutate: impl FnOnce(&mut HumanMysqlSourceDescriptorV1),
        ) -> Result<Self> {
            let root = tempfile::Builder::new()
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir_in(std::env::temp_dir().canonicalize()?)?;
            // A union of MySQL tenants only has no runner/viewer envelope.
            let control = root.path().join("control.json");
            private_write(&control, b"{\"fixture\":\"control\"}")?;
            let configuration = HumanAuthorityConfigurationV1 {
                control_config_revision: 1,
                public_config_digest: "a".repeat(64),
                oidc: None,
                files: vec![HumanConfigurationFileV1 {
                    kind: HumanConfigurationFileKindV1::ControlConfiguration,
                    storage_binding: observe_human_storage_binding(&control)?,
                }],
            };
            let mut descriptor = HumanMysqlSourceDescriptorV1 {
                source_id: ids.source,
                installation_id: ids.installation,
                durable_namespace_id: profile.namespace,
                tenant_id: profile.tenant_id.clone(),
                storage_binding: MysqlSourceBindingV1 {
                    server_uuid: config.server_uuid,
                    schema: profile.database.clone(),
                    host: config.host.clone(),
                    port: config.port,
                },
                required_format: u32::from(profile.schema_version),
                authority_marker_receipt: HumanAuthorityMarkerReceiptV1 {
                    seq: 2,
                    hash: anchor_hash.into(),
                },
            };
            mutate(&mut descriptor);
            let mut closure = HumanAuthorityClosureV1 {
                version: 1,
                installation_id: ids.installation,
                closure_id: Uuid::new_v4(),
                closure_revision: 1,
                closure_digest: String::new(),
                sources: Vec::new(),
                configuration: configuration.clone(),
                supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
                mysql_sources: vec![descriptor.clone()],
            };
            closure.closure_digest = closure.compute_digest()?;
            let manifest = root.path().join("manifest.json");
            private_write(&manifest, &serde_json::to_vec(&closure)?)?;
            Ok(Self {
                _root: root,
                manifest,
                control,
                descriptor,
                configuration,
            })
        }

        fn configured(&self) -> Result<HumanSourcesConfigurationV1> {
            Ok(HumanSourcesConfigurationV1::with_mysql_sources(
                Vec::new(),
                vec![self.descriptor.clone()],
                self.configuration.clone(),
                vec![(
                    HumanConfigurationFileKindV1::ControlConfiguration,
                    PrivateFile::open(&self.control, 4096)?,
                )],
            )?)
        }

        /// The retained owner of this closure, without opening any Store.
        pub(super) fn owner(&self) -> Result<OwnedHumanSources> {
            Ok(OwnedHumanSources::acquire(
                PrivateFile::open(&self.manifest, MAX_HUMAN_MANIFEST_BYTES as u64)?,
                self.configured()?,
            )?)
        }

        fn request(&self, store: MysqlAuditStore) -> Result<HumanOwnedStartupRequest> {
            let tenant = Arc::new(MysqlTenant::new(store, tokio::runtime::Handle::current()));
            Ok(HumanOwnedStartupRequest {
                manifest: PrivateFile::open(&self.manifest, MAX_HUMAN_MANIFEST_BYTES as u64)?,
                configuration: self.configured()?,
                sources: BTreeMap::from([(
                    self.descriptor.source_id,
                    HumanOwnedSourceOptions::MysqlTenantStore { tenant },
                )]),
            })
        }
    }

    async fn revision(
        config: &Config,
        profile: &Profile,
        runtime: &Material,
        ids: Ids,
    ) -> Result<u64> {
        let store = config.runtime_store(profile, runtime, ids)?;
        store.verify_control_projections().await?;
        store.owned_incarnation_revision().await
    }

    /// The typed human authority failure of a startup refusal.
    fn startup_failure(error: &anyhow::Error) -> Option<HumanAuthorityFailure> {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<HumanAuthorityFailure>().copied())
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires a disposable MySQL 8.4 server with fresh owned 14/TLS and 15/mTLS schemas"]
    async fn owned_human_startup_opens_the_mysql_source_and_records_its_incarnation() -> Result<()>
    {
        let (config, base) = Config::load()?;
        let admin = config.material(&base, &config.admin)?;
        let mut admin_conn = config.fixture(None, &config.admin.username, &admin).await?;
        for profile in &config.profiles {
            let version = profile.schema_version;
            let step = |text: &str| eprintln!("[{version}] {text}");
            let operator = config.material(&base, &profile.operator)?;
            let runtime = config.material(&base, &profile.runtime)?;
            let lock = lock_name(config.server_uuid, &profile.database);
            let ids = Ids {
                operation: Uuid::new_v4(),
                installation: Uuid::new_v4(),
                source: Uuid::new_v4(),
            };
            publish_owned_fresh_source(
                config.endpoint(&profile.database, &profile.operator.username),
                operator.credentials(),
                config.request(profile, ids),
            )
            .await?;
            let anchor = {
                let store = config.runtime_store(profile, &runtime, ids)?;
                store.verify_control_projections().await?;
                store.owned_authority_state().await?
            };
            wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
            ensure!(anchor.anchor_seq == 2 && anchor.revision == 0);
            step("fresh source published; anchor read at seq 2, revision 0");

            // A closure whose receipt or binding differs opens nothing.
            let foreign_anchor = Installation::new(&config, profile, ids, &"e".repeat(64), |_| {})?;
            let refused = HumanOwnedStartupBundle::open(
                foreign_anchor.request(config.runtime_store(profile, &runtime, ids)?)?,
            )
            .err()
            .context("a closure with another anchor receipt must not open")?;
            wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
            let other_port =
                Installation::new(&config, profile, ids, &anchor.anchor_hash, |descriptor| {
                    descriptor.storage_binding.port = config.port.wrapping_add(1)
                })?;
            let rebound = HumanOwnedStartupBundle::open(
                other_port.request(config.runtime_store(profile, &runtime, ids)?)?,
            )
            .err()
            .context("a closure binding another endpoint must not open")?;
            ensure!(
                startup_failure(&refused) == Some(HumanAuthorityFailure::StorageBindingMismatch)
                    && startup_failure(&rebound)
                        == Some(HumanAuthorityFailure::StorageBindingMismatch),
                "startup refusals must be StorageBindingMismatch"
            );
            ensure!(revision(&config, profile, &runtime, ids).await? == 0);
            wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
            step(
                "foreign anchor receipt and foreign endpoint refused: StorageBindingMismatch; revision still 0",
            );

            // The exact closure opens and records incarnation 1, then 2.
            let installation =
                Installation::new(&config, profile, ids, &anchor.anchor_hash, |_| {})?;
            let bundle = HumanOwnedStartupBundle::open(
                installation.request(config.runtime_store(profile, &runtime, ids)?)?,
            )?;
            ensure!(
                lock_holder(&mut admin_conn, &lock).await?.is_some(),
                "the opened source must hold its named lock"
            );
            let rival = HumanOwnedStartupBundle::open(
                installation.request(config.runtime_store(profile, &runtime, ids)?)?,
            )
            .err()
            .context("a second owner must not open the same closure")?;
            ensure!(
                startup_failure(&rival) == Some(HumanAuthorityFailure::OwnerContended),
                "the rival owner must be refused with OwnerContended"
            );
            drop(bundle);
            wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
            ensure!(revision(&config, profile, &runtime, ids).await? == 1);
            wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
            step("owner opened the source with incarnation 1; rival owner refused: OwnerContended");
            let bundle = HumanOwnedStartupBundle::open(
                installation.request(config.runtime_store(profile, &runtime, ids)?)?,
            )?;
            drop(bundle);
            wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
            ensure!(revision(&config, profile, &runtime, ids).await? == 2);
            wait_released(&mut admin_conn, &lock, Duration::from_secs(5)).await?;
            let chain = verify_owned_audit_chain(
                config.endpoint(&profile.database, &profile.operator.username),
                operator.credentials(),
                config.request(profile, ids),
            )
            .await?;
            ensure!(
                chain.head_seq == 7,
                "two incarnations follow the fresh prefix"
            );
            step("reopened by a new owner with incarnation 2; History verified at seq 7");
        }
        admin_conn.disconnect().await?;
        Ok(())
    }
}
