//! Physical G06 recipe: the owned gateway starts on a fresh owned MySQL
//! tenant. Ignored by default: it requires a disposable MySQL 8.4 server and
//! two fresh dedicated schemas, one per owned format, described by the same
//! private JSON file as `tests/mysql_owned_runtime.rs`
//! (`AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG`). Secret values stay in the
//! private files it references and never reach the output.
use super::*;
use agentsandbox::{
    api::{GatewayState, gateway_router},
    human_authority::{
        HumanAuthorityFailure, HumanAuthorityMarkerReceiptV1, HumanStorageProfileV1,
        MysqlSourceBindingV1,
    },
    mysql_storage::{
        MysqlClientIdentity, MysqlCredentials, MysqlEndpoint, MysqlOwnedPreparationRequest,
        audit::MysqlAuditStore, publish_owned_fresh_source,
    },
    policy::Policy,
};
use anyhow::ensure;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use mysql_async::{ClientIdentity, Conn, OptsBuilder, SslOpts, prelude::Queryable};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    time::{Duration, Instant},
};
use tower::ServiceExt;
use uuid::Uuid;

#[derive(serde::Deserialize)]
struct Config {
    host: String,
    port: u16,
    server_uuid: Uuid,
    ca_file: PathBuf,
    admin: Account,
    profiles: Vec<Profile>,
}

#[derive(serde::Deserialize)]
struct Profile {
    schema_version: u16,
    tenant_id: String,
    database: String,
    namespace: Uuid,
    operator: Account,
    runtime: Account,
}

#[derive(serde::Deserialize)]
struct Account {
    username: String,
    password_file: PathBuf,
    client: Option<ClientFiles>,
}

#[derive(serde::Deserialize)]
struct ClientFiles {
    cert_file: PathBuf,
    key_file: PathBuf,
}

struct Material {
    password: String,
    ca: Vec<u8>,
    client: Option<(Vec<u8>, Vec<u8>)>,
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

fn private(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let facts = std::fs::symlink_metadata(path).context("QA reference unavailable")?;
    ensure!(
        facts.is_file() && facts.mode() & 0o077 == 0,
        "QA reference must be a private regular file"
    );
    std::fs::read(path).context("QA reference unreadable")
}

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

impl Config {
    fn load() -> Result<(Self, PathBuf)> {
        let path = PathBuf::from(
            std::env::var_os("AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG")
                .context("AI_GUARD_MYSQL_OWNED_RUNTIME_QA_CONFIG required")?,
        );
        let config: Self = serde_json::from_slice(&private(&path)?)?;
        let base = path.parent().context("QA config directory")?.to_owned();
        ensure!(
            config.host == "localhost"
                && !config.server_uuid.is_nil()
                && config
                    .profiles
                    .iter()
                    .map(|profile| profile.schema_version)
                    .collect::<Vec<_>>()
                    == [14, 15],
            "QA requires the loopback name, the server UUID and the 14/TLS then 15/mTLS profiles"
        );
        Ok((config, base))
    }

    fn material(&self, base: &Path, account: &Account) -> Result<Material> {
        let password = String::from_utf8(private(&base.join(&account.password_file))?)?;
        let client = account
            .client
            .as_ref()
            .map(|files| -> Result<_> {
                Ok((
                    private(&base.join(&files.cert_file))?,
                    private(&base.join(&files.key_file))?,
                ))
            })
            .transpose()?;
        Ok(Material {
            password: password.trim_end_matches(['\r', '\n']).to_owned(),
            ca: private(&base.join(&self.ca_file))?,
            client,
        })
    }

    async fn fixture(&self, username: &str, material: &Material) -> Result<Conn> {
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
            .user(Some(username))
            .pass(Some(material.password.as_str()))
            .prefer_socket(false)
            .ssl_opts(Some(tls));
        Ok(tokio::time::timeout(Duration::from_secs(10), Conn::new(options)).await??)
    }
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

async fn wait_released(conn: &mut Conn, name: &str) -> Result<()> {
    let started = Instant::now();
    while lock_holder(conn, name).await?.is_some() {
        ensure!(
            started.elapsed() < Duration::from_secs(5),
            "the owned lock outlived the gateway state"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

/// Head sequence and the kind of its event, read by the fixture account.
async fn head(conn: &mut Conn, database: &str) -> Result<(i64, String)> {
    conn.query_first::<(i64, String), _>(format!(
        "SELECT seq, JSON_UNQUOTE(JSON_EXTRACT(CONVERT(payload USING utf8mb4), '$.kind')) \
         FROM `{database}`.ai_guard_audit_event ORDER BY seq DESC LIMIT 1"
    ))
    .await?
    .context("empty audit chain")
}

/// One private installation: a registry naming the owned MySQL tenant with
/// no runner/viewer key file, and a closure binding its source.
struct Installation {
    _root: tempfile::TempDir,
    registry: PathBuf,
    manifest: PathBuf,
}

impl Installation {
    #[allow(clippy::too_many_arguments)]
    fn new(
        config: &Config,
        base: &Path,
        profile: &Profile,
        ids: (Uuid, Uuid, Uuid),
        anchor_hash: &str,
        technical_files: bool,
        mutate: impl FnOnce(&mut HumanMysqlSourceDescriptorV1),
    ) -> Result<Self> {
        let (operation, installation, source) = ids;
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let authentication = match &profile.runtime.client {
            None => json!({"mode":"password"}),
            Some(files) => json!({
                "mode":"password_and_mtls",
                "client_cert_file":base.join(&files.cert_file),
                "client_key_file":base.join(&files.key_file),
            }),
        };
        let mut tenant = json!({
            "tenant_id":profile.tenant_id,
            "storage":{
                "backend":"mysql","host":config.host,"port":config.port,
                "database":profile.database,"username":profile.runtime.username,
                "namespace":profile.namespace,
                "password_file":base.join(&profile.runtime.password_file),
                "ca_file":base.join(&config.ca_file),
                "authentication":authentication,
                "owned_source":{
                    "schema_version":profile.schema_version,"server_uuid":config.server_uuid,
                    "operation_id":operation,"installation_id":installation,"source_id":source
                }
            }
        });
        if technical_files {
            for (field, name) in [
                ("runner_token_file", "runner"),
                ("viewer_token_file", "viewer"),
            ] {
                let path = root.path().join(name);
                private_write(&path, "t".repeat(48).as_bytes())?;
                tenant[field] = json!(path);
            }
        }
        let registry = root.path().join("tenants.json");
        private_write(
            &registry,
            &serde_json::to_vec(&json!({"version":1,"tenants":[tenant]}))?,
        )?;
        let tenants = if technical_files {
            Vec::new()
        } else {
            load_owned_tenants(&registry)?
        };
        let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;
        let configuration = HumanAuthorityConfigurationV1 {
            control_config_revision: 1,
            public_config_digest: if tenants.is_empty() {
                "a".repeat(64)
            } else {
                public_control_digest_v1(&resolved_control(1, max_events, &tenants, None)?)?
            },
            oidc: None,
            files: vec![HumanConfigurationFileV1 {
                kind: HumanConfigurationFileKindV1::ControlConfiguration,
                storage_binding: observe_human_storage_binding(&registry)?,
            }],
        };
        let mut descriptor = HumanMysqlSourceDescriptorV1 {
            source_id: source,
            installation_id: installation,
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
            installation_id: installation,
            closure_id: Uuid::new_v4(),
            closure_revision: 1,
            closure_digest: String::new(),
            sources: Vec::new(),
            configuration,
            supported_storage_profile: HumanStorageProfileV1::LocalPosixFlockV1,
            mysql_sources: vec![descriptor],
        };
        closure.closure_digest = closure.compute_digest()?;
        let closure_dir = root.path().join("closure");
        std::fs::create_dir(&closure_dir)?;
        std::fs::set_permissions(&closure_dir, std::fs::Permissions::from_mode(0o700))?;
        let manifest = closure_dir.join("manifest.json");
        private_write(&manifest, &serde_json::to_vec(&closure)?)?;
        Ok(Self {
            _root: root,
            registry,
            manifest,
        })
    }

    fn resolve(
        &self,
        envelope: Option<&Path>,
        oidc: Option<&Path>,
    ) -> Result<ResolvedOwnedSources> {
        let tenants = load_owned_tenants(&self.registry)?;
        resolve_owned_gateway_sources(
            &self.manifest,
            envelope,
            &self.registry,
            oidc,
            &tenants,
            agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?,
            1,
            None,
            Redactor::new(Vec::new()),
        )
    }

    fn open(&self) -> Result<GatewayState> {
        let opened = self.resolve(None, None)?.open_owned_gateway(false)?;
        GatewayState::for_owned_human_sources_with_mysql(
            opened.bundle,
            opened.credentials,
            Vec::new(),
            Policy::default(),
            None,
            Redactor::new(Vec::new()),
        )
    }
}

/// The status and the bounded error code of one request. Error bodies carry
/// codes only, never a credential.
async fn status(
    state: &GatewayState,
    path: &str,
    bearer: Option<&str>,
) -> Result<(StatusCode, String)> {
    let mut request = Request::builder().uri(path);
    if let Some(bearer) = bearer {
        request = request.header("authorization", format!("Bearer {bearer}"));
    }
    let response = gateway_router(state.clone())
        .oneshot(request.body(Body::empty())?)
        .await?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 4_096)
        .await
        .map_err(|_| anyhow::anyhow!("response body unavailable"))?;
    let code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| {
            ["code", "error", "status"]
                .iter()
                .find_map(|field| value.get(field).map(|code| code.to_string()))
        })
        .unwrap_or_default();
    Ok((status, code))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a disposable MySQL 8.4 server; see tests/e2e/mysql/README.md"]
async fn owned_gateway_starts_on_a_fresh_mysql_tenant_with_its_technical_routes_closed()
-> Result<()> {
    let (config, base) = Config::load()?;
    let admin = config.material(&base, &config.admin)?;
    let mut admin_conn = config.fixture(&config.admin.username, &admin).await?;
    for profile in &config.profiles {
        let version = profile.schema_version;
        let step = |text: &str| eprintln!("[gateway {version}] {text}");
        let operator = config.material(&base, &profile.operator)?;
        let runtime = config.material(&base, &profile.runtime)?;
        let ids = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let lock = lock_name(config.server_uuid, &profile.database);
        let request = || MysqlOwnedPreparationRequest {
            tenant_id: &profile.tenant_id,
            namespace_id: profile.namespace,
            schema_version: version,
            server_uuid: config.server_uuid,
            operation_id: ids.0,
            installation_id: ids.1,
            source_id: ids.2,
        };
        let published = publish_owned_fresh_source(
            MysqlEndpoint {
                host: &config.host,
                port: config.port,
                database: &profile.database,
                username: &profile.operator.username,
            },
            operator.credentials(),
            request(),
        )
        .await?;
        ensure!(published.head_seq == 5, "the fresh prefix ends at seq 5");
        // The creation anchor receipt, read through a runtime Store opening.
        let anchor = {
            let store = MysqlAuditStore::new(
                MysqlEndpoint {
                    host: &config.host,
                    port: config.port,
                    database: &profile.database,
                    username: &profile.runtime.username,
                },
                runtime.credentials(),
                &profile.tenant_id,
                profile.namespace,
                Redactor::new(vec![runtime.password.clone()]),
                10_000,
            )?
            .with_owned_source(request())?;
            store.verify_control_projections().await?;
            store.owned_authority_state().await?.anchor_hash
        };
        wait_released(&mut admin_conn, &lock).await?;
        step("published at seq 5; anchor read");

        // Refusals before any connection: no incarnation is recorded.
        let mismatched = Installation::new(&config, &base, profile, ids, &anchor, false, |d| {
            d.storage_binding.port += 1
        })?;
        let refusal = mismatched
            .resolve(None, None)
            .err()
            .context("a closure naming another port must be refused")?;
        ensure!(
            refusal.downcast_ref::<HumanAuthorityFailure>()
                == Some(&HumanAuthorityFailure::StorageBindingMismatch),
            "a registry and closure mismatch must be StorageBindingMismatch"
        );
        let installation = Installation::new(&config, &base, profile, ids, &anchor, false, |_| {})?;
        let envelope = installation._root.path().join("envelope.json");
        private_write(&envelope, b"{}")?;
        ensure!(
            installation
                .resolve(Some(&envelope), None)
                .err()
                .is_some_and(
                    |error| error.downcast_ref::<OwnedEnvelopeSelectionRefused>()
                        == Some(&OwnedEnvelopeSelectionRefused::AbsentForMysqlOnlyUnion)
                ),
            "an envelope must be refused for a union of MySQL tenants only"
        );
        ensure!(
            installation
                .resolve(None, Some(&envelope))
                .err()
                .is_some_and(|error| error.is::<OwnedMysqlOidcUnavailable>()),
            "owned OIDC must be refused with a MySQL tenant"
        );
        let with_keys = Installation::new(&config, &base, profile, ids, &anchor, true, |_| {})?;
        ensure!(
            load_owned_tenants(&with_keys.registry)
                .err()
                .is_some_and(|error| error
                    .is::<crate::gateway_config::MysqlOwnedTechnicalCredentialRefused>(
                )),
            "runner/viewer key files must be refused for an owned MySQL tenant"
        );
        ensure!(
            head(&mut admin_conn, &profile.database).await?.0 == 5,
            "a refusal before connection changed the chain"
        );
        step("closure mismatch, envelope, OIDC and key files refused; head still 5");

        // A closure with a foreign anchor is refused after the Store's proof,
        // without an incarnation.
        let foreign =
            Installation::new(&config, &base, profile, ids, &"0".repeat(64), false, |_| {})?;
        let refusal = foreign
            .open()
            .err()
            .context("a foreign anchor must be refused")?;
        ensure!(
            refusal.downcast_ref::<HumanAuthorityFailure>()
                == Some(&HumanAuthorityFailure::StorageBindingMismatch),
            "a foreign anchor must be StorageBindingMismatch"
        );
        wait_released(&mut admin_conn, &lock).await?;
        ensure!(head(&mut admin_conn, &profile.database).await?.0 == 5);
        step("foreign anchor refused; head still 5");

        // Startup records incarnation 1 and holds the source lock.
        let state = installation.open()?;
        let (seq, kind) = head(&mut admin_conn, &profile.database).await?;
        ensure!(
            seq == 6 && kind == "control.review_authority.incarnation",
            "the first opening must record incarnation 1 at seq 6"
        );
        ensure!(lock_holder(&mut admin_conn, &lock).await?.is_some());
        let rival = installation
            .open()
            .err()
            .context("a second gateway must not open a held union")?;
        ensure!(
            rival.downcast_ref::<HumanAuthorityFailure>()
                == Some(&HumanAuthorityFailure::OwnerContended),
            "a second gateway must be refused with OwnerContended"
        );
        // No runner/viewer credential exists for this tenant: a bearer in
        // another format is refused as in any owned union, and an unknown
        // local human credential is not one of this union's.
        let technical_bearer = "q".repeat(48);
        let human_bearer = format!("aigh1_{}", "0".repeat(64));
        let health = status(&state, "/healthz", None).await?;
        let technical = status(&state, "/api/v1/events", Some(&technical_bearer)).await?;
        let technical_human = status(&state, "/api/v1/events", Some(&human_bearer)).await?;
        let human = status(&state, "/api/v1/human/identity", Some(&human_bearer)).await?;
        let anonymous = status(&state, "/api/v1/human/identity", None).await?;
        step(&format!(
            "gateway started: incarnation seq 6, lock held, rival refused; /healthz {health:?}; events with a technical-format bearer {technical:?}, with an unknown local credential {technical_human:?}; identity with an unknown local credential {human:?}, anonymous {anonymous:?}"
        ));
        ensure!(
            technical.0 == StatusCode::SERVICE_UNAVAILABLE
                && technical.1.contains("identity_unavailable")
                && human.0 == StatusCode::UNAUTHORIZED
                && human.1.contains("credential_invalid")
                && anonymous.0 == StatusCode::UNAUTHORIZED
                && anonymous.1.contains("authentication_required")
                && technical_human.0 == StatusCode::SERVICE_UNAVAILABLE
                && technical_human.1.contains("identity_unavailable"),
            "closed routes must refuse every bearer of this tenant"
        );
        drop(state);
        wait_released(&mut admin_conn, &lock).await?;

        // Reopening records incarnation 2 on the same chain.
        let state = installation.open()?;
        let (seq, kind) = head(&mut admin_conn, &profile.database).await?;
        ensure!(seq == 7 && kind == "control.review_authority.incarnation");
        drop(state);
        wait_released(&mut admin_conn, &lock).await?;
        step("reopened: incarnation seq 7; lock released after drop");
    }
    admin_conn.disconnect().await?;
    Ok(())
}

/// A union of one native SQLite tenant and one owned MySQL tenant opens both
/// sources through the gateway, each recording an incarnation, and keeps the
/// envelope for the SQLite tenant only. Uses the 14/TLS profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a disposable MySQL 8.4 server; see tests/e2e/mysql/README.md"]
async fn owned_gateway_opens_a_mixed_union_of_a_sqlite_and_a_mysql_tenant() -> Result<()> {
    let (config, base) = Config::load()?;
    let profile = &config.profiles[0];
    let admin = config.material(&base, &config.admin)?;
    let mut admin_conn = config.fixture(&config.admin.username, &admin).await?;
    let operator = config.material(&base, &profile.operator)?;
    let runtime = config.material(&base, &profile.runtime)?;
    // The native SQLite installation comes first: the MySQL source is
    // published for the same installation.
    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let output = root.path().join("native");
    let installation = initialize_native_owned_sqlite(&output, "tenant-a", None)?;
    let mut closure = HumanAuthorityClosureV1::from_bytes(&std::fs::read(&installation.manifest)?)?;
    let ids = (Uuid::new_v4(), closure.installation_id, Uuid::new_v4());
    let lock = lock_name(config.server_uuid, &profile.database);
    let request = || MysqlOwnedPreparationRequest {
        tenant_id: &profile.tenant_id,
        namespace_id: profile.namespace,
        schema_version: profile.schema_version,
        server_uuid: config.server_uuid,
        operation_id: ids.0,
        installation_id: ids.1,
        source_id: ids.2,
    };
    let endpoint = |username| MysqlEndpoint {
        host: &config.host,
        port: config.port,
        database: &profile.database,
        username,
    };
    publish_owned_fresh_source(
        endpoint(&profile.operator.username),
        operator.credentials(),
        request(),
    )
    .await?;
    let anchor = {
        let store = MysqlAuditStore::new(
            endpoint(&profile.runtime.username),
            runtime.credentials(),
            &profile.tenant_id,
            profile.namespace,
            Redactor::new(vec![runtime.password.clone()]),
            10_000,
        )?
        .with_owned_source(request())?;
        store.verify_control_projections().await?;
        store.owned_authority_state().await?.anchor_hash
    };
    wait_released(&mut admin_conn, &lock).await?;

    // The same union extended with the MySQL tenant: a new registry file
    // and a closure listing both sources.
    let mixed = Installation::new(&config, &base, profile, ids, &anchor, false, |_| {})?;
    let mysql_registry: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&mixed.registry)?)?;
    let mut registry: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&installation.registry)?)?;
    registry["tenants"]
        .as_array_mut()
        .context("native registry tenants")?
        .push(mysql_registry["tenants"][0].clone());
    let registry_path = output.join("tenants-mixed.json");
    private_write(&registry_path, &serde_json::to_vec(&registry)?)?;
    let tenants = load_owned_tenants(&registry_path)?;
    let max_events = agentsandbox::audit::DEFAULT_GATEWAY_AUDIT_MAX_EVENTS_ARG.parse()?;
    let mysql_closure = HumanAuthorityClosureV1::from_bytes(&std::fs::read(&mixed.manifest)?)?;
    closure.mysql_sources = mysql_closure.mysql_sources.clone();
    closure.closure_revision += 1;
    closure.configuration.public_config_digest = public_control_digest_v1(&resolved_control(
        installation.control_revision,
        max_events,
        &tenants,
        None,
    )?)?;
    for file in &mut closure.configuration.files {
        if file.kind == HumanConfigurationFileKindV1::ControlConfiguration {
            file.storage_binding = observe_human_storage_binding(&registry_path)?;
        }
    }
    closure.closure_digest = closure.compute_digest()?;
    let manifest = installation
        .manifest
        .parent()
        .context("native closure directory")?
        .join("manifest-mixed.json");
    private_write(&manifest, &serde_json::to_vec(&closure)?)?;
    let sqlite_incarnations = || -> Result<i64> {
        let db = rusqlite::Connection::open_with_flags(
            output.join("events.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        Ok(db.query_row(
            "SELECT COUNT(*) FROM events WHERE kind = 'control.review_authority.incarnation'",
            [],
            |row| row.get(0),
        )?)
    };
    let before = sqlite_incarnations()?;

    let redactor = Redactor::new(crate::gateway_config::technical_secrets(&tenants));
    let opened = resolve_owned_gateway_sources(
        &manifest,
        Some(&installation.envelope),
        &registry_path,
        None,
        &tenants,
        max_events,
        installation.control_revision,
        None,
        redactor.clone(),
    )?
    .open_owned_gateway(false)?;
    let tokens = tenants
        .iter()
        .filter_map(|tenant| {
            tenant.technical.as_ref().map(|technical| {
                (
                    tenant.tenant_id.clone(),
                    technical.runner_token.clone(),
                    technical.viewer_token.clone(),
                )
            })
        })
        .collect::<Vec<_>>();
    ensure!(tokens.len() == 1 && opened.credentials.is_some());
    let state = GatewayState::for_owned_human_sources_with_mysql(
        opened.bundle,
        opened.credentials,
        tokens,
        Policy::default(),
        None,
        redactor,
    )?;
    let (seq, kind) = head(&mut admin_conn, &profile.database).await?;
    ensure!(
        seq == 6 && kind == "control.review_authority.incarnation",
        "the MySQL tenant must record its incarnation"
    );
    ensure!(
        sqlite_incarnations()? == before + 1,
        "the SQLite tenant must record its incarnation"
    );
    ensure!(lock_holder(&mut admin_conn, &lock).await?.is_some());
    let health = status(&state, "/healthz", None).await?;
    ensure!(health.0 == StatusCode::OK, "healthz {health:?}");
    eprintln!(
        "[mixed 14] SQLite and MySQL tenants opened by one union: MySQL incarnation at seq 6, SQLite incarnations {before} -> {}, /healthz {health:?}",
        sqlite_incarnations()?
    );
    drop(state);
    wait_released(&mut admin_conn, &lock).await?;
    admin_conn.disconnect().await?;
    Ok(())
}
