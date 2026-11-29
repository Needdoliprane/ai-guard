use super::super::fresh_anchor::{ConfiguredTenantNamespace, FreshAnchorRequestV1};
use super::{
    EmptyTargetOperation, FreshSourceMode, MysqlOwnedPreparationRefusal,
    MysqlOwnedPreparationRequest, OwnedAuditLock, prepare_empty_owned_target,
    prepare_owned_fresh_source, verify_owned_audit_chain,
};
use crate::{
    audit::{event_codec::prepare_event, review_binding_fixture, worker_admission::ControlRecord},
    control::{AdmissionRefusalV1, QuotaPolicyV1},
    control_fs::PrivateFile,
    diagnostics::gateway_files::{
        MySqlAuthenticationFiles, SelectedTenantStorage, decode_tenant_registry,
        read_tenant_registry_file, select_tenant_storage,
    },
    model::Event,
    mysql_storage::{
        MAX_CERTIFICATE_BYTES, MAX_PASSWORD_BYTES, MAX_PRIVATE_KEY_BYTES, MysqlAuthentication,
        MysqlClientIdentity, MysqlCredentials, MysqlEndpoint, MysqlProbeError,
        audit::{AuditHead, MysqlAuditStore},
        connect_options, driver_error, open_verified, worker,
    },
    redaction::Redactor,
};
use anyhow::{Context, Result, ensure};
use mysql_async::{TxOpts, prelude::Queryable};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires fresh dedicated loopback MySQL 8.4 QA schemas and TLS operator credentials"]
async fn owned_audit_tables_remain_unpublished_and_refuse_reentry() -> Result<()> {
    let server = Uuid::parse_str(&std::env::var("AI_GUARD_MYSQL_OWNED_AUDIT_QA_SERVER_UUID")?)?;
    for (version, env) in [
        (14, "AI_GUARD_MYSQL_OWNED_AUDIT_14_QA_REGISTRY"),
        (15, "AI_GUARD_MYSQL_OWNED_AUDIT_15_QA_REGISTRY"),
    ] {
        let registry_path = PathBuf::from(std::env::var_os(env).context("QA registry required")?);
        let directory = registry_path
            .parent()
            .context("QA registry directory required")?;
        let registry = decode_tenant_registry(&read_tenant_registry_file(&registry_path)?)?;
        let [tenant] = registry.tenants.as_slice() else {
            anyhow::bail!("QA requires exactly one tenant per registry");
        };
        crate::tenancy::validate_tenant_id(&tenant.tenant_id)?;
        let SelectedTenantStorage::MySql(profile) =
            select_tenant_storage(tenant.data.as_deref(), tenant.storage.as_ref())?
        else {
            anyhow::bail!("QA requires MySQL storage");
        };
        let namespace = profile.namespace.simple().to_string();
        ensure!(
            profile.host == "localhost"
                && !profile.namespace.is_nil()
                && profile.database == format!("qa_audit_{namespace}")
                && profile.username == format!("qa_m_{}", &namespace[..24]),
            "QA requires a dedicated loopback schema and operator account"
        );
        let open = |path: &Path, max: usize| PrivateFile::open(&directory.join(path), max as u64);
        let password = open(&profile.password_file, MAX_PASSWORD_BYTES)?;
        let ca = open(&profile.ca_file, MAX_CERTIFICATE_BYTES)?;
        let client_material = match &profile.authentication {
            MySqlAuthenticationFiles::Password {} => None,
            MySqlAuthenticationFiles::PasswordAndMtls {
                client_cert_file,
                client_key_file,
            } => Some((
                open(client_cert_file, MAX_CERTIFICATE_BYTES)?,
                open(client_key_file, MAX_PRIVATE_KEY_BYTES)?,
            )),
        };
        let password = std::str::from_utf8(password.bytes())?.trim_end_matches(['\r', '\n']);
        let endpoint = || MysqlEndpoint {
            host: &profile.host,
            port: profile.port.get(),
            database: &profile.database,
            username: &profile.username,
        };
        let credentials = || MysqlCredentials {
            password,
            ca_pem: ca.bytes(),
            client_identity: client_material.as_ref().map(|(certificate, key)| {
                MysqlClientIdentity {
                    certificate_chain_pem: certificate.bytes(),
                    private_key_pem: key.bytes(),
                }
            }),
        };
        let anchor = FreshAnchorRequestV1 {
            operation_id: Uuid::from_u128(300 + u128::from(version)),
            schema_version: version,
            tenant_id: tenant.tenant_id.clone(),
            namespace_id: profile.namespace,
            installation_id: Uuid::from_u128(400),
            source_id: Uuid::from_u128(400 + u128::from(version)),
            server_uuid: server,
            schema: profile.database.clone(),
        };
        let redactor = Redactor::new(Vec::new());
        let configured = ConfiguredTenantNamespace {
            tenant_id: &tenant.tenant_id,
            namespace_id: profile.namespace,
        };
        let install = || {
            prepare_empty_owned_target(
                endpoint(),
                credentials(),
                server,
                version,
                EmptyTargetOperation::InstallUnpublishedTables {
                    request: &anchor,
                    configured,
                    redactor: &redactor,
                },
            )
        };
        install().await?;
        let refusal = install()
            .await
            .err()
            .context("unpublished target was accepted")?;
        ensure!(
            refusal.downcast_ref::<MysqlOwnedPreparationRefusal>()
                == Some(&MysqlOwnedPreparationRefusal::TargetNotEmpty),
            "expected a target inventory refusal"
        );
        let refusal = prepare_owned_fresh_source(
            endpoint(),
            credentials(),
            &anchor,
            configured,
            &redactor,
            FreshSourceMode::PublishOrVerify,
        )
        .await
        .err()
        .context("unpublished target yielded a publication receipt")?;
        ensure!(
            refusal.to_string() == "MySQL owned publication singleton is absent",
            "expected read-only refusal for the unpublished target"
        );
        let legacy = MysqlAuditStore::new(
            endpoint(),
            credentials(),
            &tenant.tenant_id,
            profile.namespace,
            Redactor::new(Vec::new()),
            128,
        )?;
        let require_refusal = |operation: &str, error: Option<anyhow::Error>| -> Result<()> {
            let error = error.with_context(|| {
                format!("Legacy accepted the unpublished target ({operation}, Store{version})")
            })?;
            ensure!(
                !matches!(
                    error.downcast_ref::<MysqlProbeError>(),
                    Some(MysqlProbeError::ServerRefused(1142))
                ),
                "Legacy {operation} on Store{version}: QA privilege refusal (MySQL 1142)"
            );
            ensure!(
                error.to_string() == "MySQL audit schema was not prepared",
                "Legacy {operation} on Store{version} did not observe the unpublished-state refusal"
            );
            Ok(())
        };
        require_refusal("verify", legacy.verify().await.err())?;
        require_refusal("initialize", legacy.initialize().await.err())?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires fresh dedicated loopback MySQL 8.4 QA schemas and TLS operator credentials"]
async fn owned_fresh_source_publishes_once_and_replays_exactly() -> Result<()> {
    let server = Uuid::parse_str(&std::env::var("AI_GUARD_MYSQL_OWNED_AUDIT_QA_SERVER_UUID")?)?;
    for (version, env) in [
        (14, "AI_GUARD_MYSQL_OWNED_PUBLISH_14_QA_REGISTRY"),
        (15, "AI_GUARD_MYSQL_OWNED_PUBLISH_15_QA_REGISTRY"),
    ] {
        let registry_path = PathBuf::from(std::env::var_os(env).context("QA registry required")?);
        let directory = registry_path
            .parent()
            .context("QA registry directory required")?;
        let registry = decode_tenant_registry(&read_tenant_registry_file(&registry_path)?)?;
        let [tenant] = registry.tenants.as_slice() else {
            anyhow::bail!("QA requires exactly one tenant per registry");
        };
        crate::tenancy::validate_tenant_id(&tenant.tenant_id)?;
        let SelectedTenantStorage::MySql(profile) =
            select_tenant_storage(tenant.data.as_deref(), tenant.storage.as_ref())?
        else {
            anyhow::bail!("QA requires MySQL storage");
        };
        let namespace = profile.namespace.simple().to_string();
        ensure!(
            profile.host == "localhost"
                && !profile.namespace.is_nil()
                && profile.database == format!("qa_audit_{namespace}")
                && profile.username == format!("qa_m_{}", &namespace[..24]),
            "QA requires a dedicated loopback schema and operator account"
        );
        let open = |path: &Path, max: usize| PrivateFile::open(&directory.join(path), max as u64);
        let password = open(&profile.password_file, MAX_PASSWORD_BYTES)?;
        let ca = open(&profile.ca_file, MAX_CERTIFICATE_BYTES)?;
        let client_material = match &profile.authentication {
            MySqlAuthenticationFiles::Password {} => None,
            MySqlAuthenticationFiles::PasswordAndMtls {
                client_cert_file,
                client_key_file,
            } => Some((
                open(client_cert_file, MAX_CERTIFICATE_BYTES)?,
                open(client_key_file, MAX_PRIVATE_KEY_BYTES)?,
            )),
        };
        let password = std::str::from_utf8(password.bytes())?.trim_end_matches(['\r', '\n']);
        let endpoint = || MysqlEndpoint {
            host: &profile.host,
            port: profile.port.get(),
            database: &profile.database,
            username: &profile.username,
        };
        let credentials = || MysqlCredentials {
            password,
            ca_pem: ca.bytes(),
            client_identity: client_material.as_ref().map(|(certificate, key)| {
                MysqlClientIdentity {
                    certificate_chain_pem: certificate.bytes(),
                    private_key_pem: key.bytes(),
                }
            }),
        };
        let anchor = FreshAnchorRequestV1 {
            operation_id: Uuid::from_u128(500 + u128::from(version)),
            schema_version: version,
            tenant_id: tenant.tenant_id.clone(),
            namespace_id: profile.namespace,
            installation_id: Uuid::from_u128(600),
            source_id: Uuid::from_u128(600 + u128::from(version)),
            server_uuid: server,
            schema: profile.database.clone(),
        };
        let configured = ConfiguredTenantNamespace {
            tenant_id: &tenant.tenant_id,
            namespace_id: profile.namespace,
        };
        let redactor = Redactor::new(Vec::new());
        let publish = || {
            prepare_owned_fresh_source(
                endpoint(),
                credentials(),
                &anchor,
                configured,
                &redactor,
                FreshSourceMode::PublishOrVerify,
            )
        };
        let receipt = publish().await?;
        ensure!(
            receipt.target_schema_version == version && receipt.head_seq == 5,
            "fresh publication did not commit all control genesis events"
        );
        ensure!(
            receipt.head_hash.len() == 64,
            "fresh publication head is not a digest"
        );

        // Simulate a lost receipt by resubmitting the exact operation.
        let replay = publish()
            .await
            .context("exact publication replay refused")?;
        ensure!(
            replay.target_schema_version == version
                && replay.head_seq == receipt.head_seq
                && replay.head_hash == receipt.head_hash,
            "exact replay did not return the verified publication head"
        );

        for (field, divergent) in [
            (
                "operation",
                FreshAnchorRequestV1 {
                    operation_id: Uuid::from_u128(701),
                    ..anchor.clone()
                },
            ),
            (
                "installation",
                FreshAnchorRequestV1 {
                    installation_id: Uuid::from_u128(702),
                    ..anchor.clone()
                },
            ),
            (
                "source",
                FreshAnchorRequestV1 {
                    source_id: Uuid::from_u128(703),
                    ..anchor.clone()
                },
            ),
            (
                "namespace",
                FreshAnchorRequestV1 {
                    namespace_id: Uuid::from_u128(704),
                    ..anchor.clone()
                },
            ),
            (
                "tenant",
                FreshAnchorRequestV1 {
                    tenant_id: "foreign-qa-tenant".into(),
                    ..anchor.clone()
                },
            ),
            (
                "server",
                FreshAnchorRequestV1 {
                    server_uuid: Uuid::from_u128(705),
                    ..anchor.clone()
                },
            ),
            (
                "format",
                FreshAnchorRequestV1 {
                    schema_version: if version == 14 { 15 } else { 14 },
                    ..anchor.clone()
                },
            ),
        ] {
            let divergent_scope = ConfiguredTenantNamespace {
                tenant_id: &divergent.tenant_id,
                namespace_id: divergent.namespace_id,
            };
            ensure!(
                prepare_owned_fresh_source(
                    endpoint(),
                    credentials(),
                    &divergent,
                    divergent_scope,
                    &redactor,
                    FreshSourceMode::PublishOrVerify,
                )
                .await
                .is_err(),
                "divergent {field} yielded a publication receipt"
            );
        }
        let after_refusals = publish().await?;
        ensure!(
            after_refusals.head_seq == receipt.head_seq
                && after_refusals.head_hash == receipt.head_hash,
            "divergent replays changed the publication head"
        );

        // The old gateway remains closed to the owned published version.
        let legacy = MysqlAuditStore::new(
            endpoint(),
            credentials(),
            &tenant.tenant_id,
            profile.namespace,
            Redactor::new(Vec::new()),
            128,
        )?;
        for error in [legacy.verify().await.err(), legacy.initialize().await.err()] {
            ensure!(
                error
                    .context("Legacy accepted the owned published target")?
                    .to_string()
                    == "unsupported MySQL audit schema version"
            );
        }

        // Only the control projections are initialized at publication.
        // The Review projection is empty until the following fixture step.
        type ReviewFixtureState = (
            i64,
            Vec<u8>,
            u64,
            u8,
            Vec<u8>,
            i64,
            Vec<u8>,
            Option<i64>,
            Option<Vec<u8>>,
            i64,
            Vec<u8>,
            Vec<u8>,
        );
        let read_fixture = "SELECT s.head_seq, s.head_hash, s.payload_bytes, \
                            r.singleton, r.source_id, r.anchor_seq, r.anchor_hash, \
                            r.incarnation_seq, r.incarnation_hash, r.incarnation_revision, \
                            r.snapshot_json, r.snapshot_hash \
                            FROM review_authority_meta r \
                            JOIN ai_guard_audit_state s ON s.singleton=r.singleton";
        let (options, _) = connect_options(&endpoint(), credentials())?;
        let (mut witness, _) =
            open_verified(options.into(), &profile.database, &profile.username).await?;
        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let anchor_hash: String = witness
            .exec_first(
                "SELECT hash FROM ai_guard_audit_event WHERE seq=2 AND event_id=?",
                (anchor.operation_id.to_string(),),
            )
            .await
            .map_err(driver_error)?
            .context("the creation anchor must remain at sequence 2")?;
        let genesis: Vec<(i64, String, String)> = witness
            .query(
                "SELECT e.seq, e.hash, e.payload FROM ai_guard_audit_event e
                 JOIN ai_guard_identity_meta m ON m.genesis_seq=e.seq AND m.genesis_hash=e.hash
                 WHERE m.singleton=1 AND m.authorization_revision=0
                 UNION ALL
                 SELECT e.seq, e.hash, e.payload FROM ai_guard_audit_event e
                 JOIN ai_guard_workload_meta m ON m.genesis_seq=e.seq AND m.genesis_hash=e.hash
                 WHERE m.singleton=1
                 UNION ALL
                 SELECT e.seq, e.hash, e.payload FROM ai_guard_audit_event e
                 JOIN ai_guard_broker_registry_meta m ON m.genesis_seq=e.seq AND m.genesis_hash=e.hash
                 WHERE m.singleton=1
                 ORDER BY seq",
            )
            .await
            .map_err(driver_error)?;
        let kinds: Vec<_> = genesis
            .iter()
            .map(|(seq, _, payload)| Ok((*seq, serde_json::from_str::<Event>(payload)?.kind)))
            .collect::<Result<_>>()?;
        ensure!(
            kinds.iter().map(|(seq, kind)| (*seq, kind.as_str())).eq([
                (3, "control.identity.genesis"),
                (4, "control.workload.genesis"),
                (5, "control.broker_registry.genesis"),
            ]) && genesis
                .last()
                .is_some_and(|(_, hash, _)| hash == &receipt.head_hash),
            "the three published projections must refer to the exact control genesis events"
        );
        witness
            .exec_drop(
                "INSERT INTO review_authority_meta \
                 (singleton, source_id, anchor_seq, anchor_hash, incarnation_seq, \
                  incarnation_hash, incarnation_revision, snapshot_json, snapshot_hash) \
                 VALUES (1, ?, 2, ?, NULL, NULL, 0, '{}', ?)",
                (anchor.source_id.to_string(), &anchor_hash, "0".repeat(64)),
            )
            .await
            .map_err(driver_error)?;
        let before = witness
            .query_first::<ReviewFixtureState, _>(read_fixture)
            .await
            .map_err(driver_error);
        witness_lock.release(&mut witness).await?;
        let before = before?.context("Review projection fixture is absent")?;
        let (head_seq, head_hash, payload_bytes, _, _, _, _, seq, hash, revision, ..) = &before;
        ensure!(
            *head_seq == receipt.head_seq
                && head_hash.as_slice() == receipt.head_hash.as_bytes()
                && seq.is_none()
                && hash.is_none()
                && *revision == 0,
            "Review fixture differs from the published audit head"
        );

        let verify_history = || {
            verify_owned_audit_chain(
                endpoint(),
                credentials(),
                MysqlOwnedPreparationRequest {
                    tenant_id: &anchor.tenant_id,
                    namespace_id: anchor.namespace_id,
                    schema_version: version,
                    server_uuid: server,
                    operation_id: anchor.operation_id,
                    installation_id: anchor.installation_id,
                    source_id: anchor.source_id,
                },
            )
        };
        // The projection exists only after a Review incarnation: an anchor
        // row without one is refused, exactly as at the gateway opening.
        ensure!(
            verify_history()
                .await
                .err()
                .context("history accepted a Review row without an incarnation")?
                .to_string()
                == "MySQL Review authority projection differs from the verified audit chain",
            "expected refusal of the Review row without an incarnation"
        );

        let after_history_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database)
            .await
            .context(
                "independent session could not reacquire the target lock after verification",
            )?;
        let after_history = witness
            .query_first::<ReviewFixtureState, _>(read_fixture)
            .await
            .map_err(driver_error);
        after_history_lock.release(&mut witness).await?;
        ensure!(
            after_history?.as_ref() == Some(&before),
            "refusing the Review row changed the audit head or that row"
        );

        ensure!(
            publish()
                .await
                .err()
                .context("divergent projection was accepted")?
                .to_string()
                == "MySQL fresh owned common projections contain rows",
            "expected refusal of the divergent projection"
        );
        let unchanged = witness
            .query_first::<ReviewFixtureState, _>(read_fixture)
            .await
            .map_err(driver_error)?;
        ensure!(
            unchanged.as_ref() == Some(&before),
            "refusing a divergent projection changed the retained state"
        );

        // The anchor has a real receipt but cannot be its own successor.
        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let changed = witness
            .query_drop(
                "UPDATE review_authority_meta SET incarnation_seq=anchor_seq, \
                 incarnation_hash=anchor_hash, incarnation_revision=1 WHERE singleton=1",
            )
            .await
            .map_err(driver_error);
        witness_lock.release(&mut witness).await?;
        changed?;
        ensure!(
            verify_history()
                .await
                .err()
                .context("history accepted the creation anchor as an incarnation")?
                .to_string()
                == "MySQL Review authority projection differs from the verified audit chain",
            "expected refusal of the creation anchor as an incarnation"
        );
        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let after_refusal = witness
            .query_first::<ReviewFixtureState, _>(read_fixture)
            .await
            .map_err(driver_error);
        witness_lock.release(&mut witness).await?;
        let mut expected = before.clone();
        expected.7 = Some(2);
        expected.8 = Some(anchor_hash.as_bytes().to_vec());
        expected.9 = 1;
        ensure!(
            after_refusal?.as_ref() == Some(&expected),
            "refusing the creation anchor as an incarnation changed the retained state"
        );

        // Remove the foreign Review row and append a typed Review binding together.
        // The QA operator holds DELETE on its disposable schema for this fixture.
        let clear_incarnation = "DELETE FROM review_authority_meta WHERE singleton=1";
        let mut head = AuditHead {
            seq: receipt.head_seq,
            hash: receipt.head_hash.clone(),
            payload_bytes: *payload_bytes,
        };
        let (event, binding) = review_binding_fixture(
            &anchor.tenant_id,
            anchor.source_id,
            anchor.namespace_id,
            head.seq + 1,
        )?;
        let (event, payload) = prepare_event(&redactor, event)?;
        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let mut tx = witness
            .start_transaction(TxOpts::default())
            .await
            .map_err(driver_error)?;
        witness_lock.verify(&mut tx).await?;
        tx.query_drop(clear_incarnation)
            .await
            .map_err(driver_error)?;
        super::publication::insert_event(&mut tx, &mut head, &event, &payload).await?;
        tx.exec_drop(
            "UPDATE ai_guard_audit_state SET head_seq=?,head_hash=?,payload_bytes=? WHERE singleton=1",
            (head.seq, &head.hash, head.payload_bytes),
        )
        .await
        .map_err(driver_error)?;
        tx.exec_drop(
            "INSERT INTO runner_review_bindings \
             (binding_id,credential_id,tenant_id,active,binding_revision,policy_revision, \
              snapshot_json,snapshot_hash,last_event_seq) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                &binding.binding_id,
                &binding.credential_id,
                &binding.tenant_id,
                u8::from(binding.active),
                binding.binding_revision,
                binding.policy_revision,
                &binding.snapshot_json,
                &binding.snapshot_hash,
                binding.last_event_seq,
            ),
        )
        .await
        .map_err(driver_error)?;
        tx.commit().await.map_err(driver_error)?;
        witness_lock.release(&mut witness).await?;
        let bound = verify_history()
            .await
            .context("history rejected the exact Review binding projection")?;
        ensure!(
            bound.verification_mode == "owned_audit_chain"
                && bound.target_schema_version == version
                && (bound.head_seq, bound.head_hash.clone(), bound.payload_bytes)
                    == (head.seq, head.hash.clone(), head.payload_bytes)
                && matches!(
                    (version, &bound.configured_authentication),
                    (14, MysqlAuthentication::Password)
                        | (15, MysqlAuthentication::PasswordAndMtls)
                )
                && bound.tls_version == receipt.tls_version,
            "Review binding replay returned a different mode, head or connection profile"
        );

        // A row naming an existing event that is not an incarnation, with
        // the anchor's hash, is refused.
        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let changed = witness
            .exec_drop(
                "INSERT INTO review_authority_meta \
                 (singleton, source_id, anchor_seq, anchor_hash, incarnation_seq, \
                  incarnation_hash, incarnation_revision, snapshot_json, snapshot_hash) \
                 VALUES (1, ?, 2, ?, ?, ?, 1, '{}', ?)",
                (
                    anchor.source_id.to_string(),
                    &anchor_hash,
                    head.seq,
                    &anchor_hash,
                    "0".repeat(64),
                ),
            )
            .await
            .map_err(driver_error);
        witness_lock.release(&mut witness).await?;
        changed?;
        ensure!(
            verify_history()
                .await
                .err()
                .context("history accepted a divergent incarnation hash")?
                .to_string()
                == "MySQL Review authority projection differs from the verified audit chain",
            "expected refusal of the divergent incarnation hash"
        );

        // Restore the authority row before checking the binding's own SQL reference.
        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let mut tx = witness
            .start_transaction(TxOpts::default())
            .await
            .map_err(driver_error)?;
        witness_lock.verify(&mut tx).await?;
        tx.query_drop(clear_incarnation)
            .await
            .map_err(driver_error)?;
        tx.exec_drop(
            "UPDATE runner_review_bindings SET last_event_seq=? WHERE binding_id=?",
            (receipt.head_seq, &binding.binding_id),
        )
        .await
        .map_err(driver_error)?;
        tx.commit().await.map_err(driver_error)?;
        witness_lock.release(&mut witness).await?;
        ensure!(
            verify_history()
                .await
                .err()
                .context("history accepted the Review binding at a different sequence")?
                .to_string()
                == "MySQL Review binding projection differs from the verified audit chain",
            "expected refusal of the Review binding at a different sequence"
        );
        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let after_binding_refusal = witness
            .query_first::<(i64, String, u64, i64, String), _>(
                "SELECT s.head_seq,s.head_hash,s.payload_bytes,r.last_event_seq,r.snapshot_hash \
                 FROM ai_guard_audit_state s CROSS JOIN runner_review_bindings r \
                 WHERE s.singleton=1",
            )
            .await
            .map_err(driver_error);
        witness_lock.release(&mut witness).await?;
        ensure!(
            after_binding_refusal?
                == Some((
                    head.seq,
                    head.hash.clone(),
                    head.payload_bytes,
                    receipt.head_seq,
                    binding.snapshot_hash,
                )),
            "refusing the Review binding at a different sequence changed the retained state"
        );

        // A valid journal extension still requires the matching worker projection.
        // Use a refusal receipt so the fixture never reserves a worker or quota.
        let refusal = ControlRecord {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            action: "admit".into(),
            input_hash: "0".repeat(64),
            previous_revision: None,
            worker: None,
            snapshot_hash: None,
            observation: None,
            allocation: None,
            refusal: Some(AdmissionRefusalV1::Quota),
            admission_policy: Some(serde_json::json!({"quota": QuotaPolicyV1::default()})),
        };
        let (event, payload) = prepare_event(&redactor, worker::event(&refusal)?)?;
        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let mut tx = witness
            .start_transaction(TxOpts::default())
            .await
            .map_err(driver_error)?;
        witness_lock.verify(&mut tx).await?;
        tx.exec_drop(
            "UPDATE runner_review_bindings SET last_event_seq=? WHERE binding_id=?",
            (binding.last_event_seq, &binding.binding_id),
        )
        .await
        .map_err(driver_error)?;
        super::publication::insert_event(&mut tx, &mut head, &event, &payload).await?;
        tx.exec_drop(
            "UPDATE ai_guard_audit_state SET head_seq=?,head_hash=?,payload_bytes=? WHERE singleton=1",
            (head.seq, &head.hash, head.payload_bytes),
        )
        .await
        .map_err(driver_error)?;
        tx.commit().await.map_err(driver_error)?;
        witness_lock.release(&mut witness).await?;
        ensure!(
            verify_history()
                .await
                .err()
                .context("history accepted an incomplete worker projection")?
                .to_string()
                == "MySQL worker audit event lacks its projection",
            "expected the worker journal/projection consistency refusal"
        );

        let witness_lock = OwnedAuditLock::acquire(&mut witness, server, &profile.database).await?;
        let mut tx = witness
            .start_transaction(TxOpts::default())
            .await
            .map_err(driver_error)?;
        witness_lock.verify(&mut tx).await?;
        worker::persist(&mut tx, &refusal, head.seq).await?;
        tx.commit().await.map_err(driver_error)?;
        witness_lock.release(&mut witness).await?;
        let verified = verify_history().await?;
        ensure!(
            (
                verified.head_seq,
                verified.head_hash,
                verified.payload_bytes
            ) == (head.seq, head.hash, head.payload_bytes),
            "the matched worker projection must verify without changing the audit head"
        );
        witness.disconnect().await.map_err(driver_error)?;
    }
    Ok(())
}
