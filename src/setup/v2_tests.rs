//! Real private preparation/reopen regressions; no IdP, provider or runtime.
use super::*;
use crate::audit::authentication::{
    AuthenticationAudit, AuthenticationCapacityPlanV1, AuthenticationCapacityV1,
    AuthenticationTenantCapacityV1,
};
use crate::setup::storage::Preparation;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

/// Private (0700) parent on the canonical temporary path: the control walk
/// opens every component with O_NOFOLLOW and refuses the macOS /var alias,
/// so the fixture must not hand a symlinked pathname to Directory/PrivateFile.
fn parent() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fs::canonicalize(std::env::temp_dir()).unwrap())
        .unwrap()
}
fn legacy() -> SetupManifestV1 {
    // Keep the historical public shape independent of the upgraded DEMO file.
    let mut value: serde_json::Value = serde_json::from_str(include_str!(
        "../../docs/setup/sso/examples/local-demo.json"
    ))
    .unwrap();
    value["version"] = 1.into();
    value.as_object_mut().unwrap().remove("capacity_plan");
    serde_json::from_value(value).unwrap()
}
fn manifest() -> SetupManifestV2 {
    let v1 = legacy();
    let plan = AuthenticationCapacityPlanV1 {
        version: 1,
        unscoped: AuthenticationCapacityV1 {
            max_records: 20,
            max_serialized_bytes: 100_000,
        },
        tenants: v1
            .tenants
            .iter()
            .map(|tenant| AuthenticationTenantCapacityV1 {
                tenant_id: tenant.tenant_id.clone(),
                capacity: AuthenticationCapacityV1 {
                    max_records: 1000,
                    max_serialized_bytes: 1_000_000,
                },
            })
            .collect(),
    };
    SetupManifestV2 {
        version: 2,
        gateway: v1.gateway,
        authentication_policy: v1.authentication_policy,
        capacity_plan: plan,
        ca_bundle_pem: v1.ca_bundle_pem,
        tenants: v1.tenants,
    }
}
fn audit(root: &Path, preparation: &Preparation) -> AuthenticationAudit {
    AuthenticationAudit::open_existing(
        &root.join("authentication.sqlite"),
        preparation.installation_id,
        preparation.manifest.authentication_policy.clone(),
        Redactor::new(vec![]),
    )
    .unwrap()
}
fn entries(root: &Path) -> BTreeSet<std::ffi::OsString> {
    fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect()
}

#[test]
fn invalid_v2_funding_or_scope_fails_before_any_artifact() {
    for kind in 0..4 {
        let root = parent();
        let output = root.path().join("installation");
        let mut input = manifest();
        match kind {
            0 => input.authentication_policy.max_records = 2,
            1 => input.authentication_policy.max_serialized_bytes = 1000,
            2 => input.capacity_plan.tenants[0].tenant_id = "unconfigured-tenant".into(),
            _ => input
                .capacity_plan
                .tenants
                .push(input.capacity_plan.tenants[0].clone()),
        }
        if kind == 1 {
            let mut common = legacy();
            common.authentication_policy = input.authentication_policy.clone();
            assert!(
                common.validate().is_ok(),
                "the policy/common genesis preflight must pass before testing V4 partition funding"
            );
        }
        let before = entries(root.path());
        assert!(storage::prepare(input, &output).is_err());
        assert_eq!(entries(root.path()), before);
        assert!(!output.exists());
    }
}

#[test]
fn v1_origin_and_replay_keep_their_exact_meaning() {
    let root = parent();
    let output = root.path().join("legacy");
    storage::prepare(legacy(), &output).unwrap();
    let preparation: Preparation =
        serde_json::from_slice(&fs::read(output.join("preparation.json")).unwrap()).unwrap();
    assert_eq!(preparation.version, 1);
    let ledger = audit(&output, &preparation);
    assert_eq!(ledger.format_version().unwrap(), 3);
    let verified = ledger.verify().unwrap();
    assert_eq!(verified.records, 1);
    let origin = fs::read(output.join("authentication-origin.json")).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&origin).unwrap();
    assert_eq!(value["version"], 1);
    assert_eq!(value["genesis"]["sequence"], 1);
    drop(ledger);
    storage::resume(&output).unwrap();
    assert_eq!(
        fs::read(output.join("authentication-origin.json")).unwrap(),
        origin
    );
    assert_eq!(audit(&output, &preparation).verify().unwrap(), verified);
}

#[test]
fn v2_wire_rejects_missing_plan_unknown_fields_and_version_mixing() {
    for case in 0..4 {
        let root = parent();
        let input_file = root.path().join("input.json");
        let output = root.path().join("installation");
        let mut value = serde_json::to_value(manifest()).unwrap();
        match case {
            0 => {
                value.as_object_mut().unwrap().remove("capacity_plan");
            }
            1 => {
                value["unexpected"] = true.into();
            }
            2 => {
                value["version"] = 1.into();
            }
            _ => {
                value["capacity_plan"]["unexpected"] = true.into();
            }
        }
        fs::write(&input_file, serde_json::to_vec(&value).unwrap()).unwrap();
        fs::set_permissions(&input_file, fs::Permissions::from_mode(0o600)).unwrap();
        let before = entries(root.path());
        assert!(
            execute(SetupArgs {
                command: SetupCommand::Prepare(PrepareArgs {
                    input: input_file,
                    output_dir: output.clone(),
                    demo_defaults: false,
                })
            })
            .is_err()
        );
        assert_eq!(entries(root.path()), before);
        assert!(!output.exists());
    }
}

#[tokio::test]
async fn v2_isolated_demo_http_prepares_native_owned_closure_without_legacy_tokens_or_ca() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let root = parent();
    let output = root.path().join("demo-native");
    let demo: SetupManifestV2 = serde_json::from_str(include_str!(
        "../../docs/setup/sso/examples/local-demo.json"
    ))
    .unwrap();
    let expected_issuer = demo.gateway.provider.issuer.clone();
    let expected_origin = demo.gateway.web_origin.clone();

    // An isolated_demo_http V2 manifest with a TLS CA bundle is refused before creation.
    let mut bad = demo.clone();
    bad.ca_bundle_pem =
        Some(include_str!("../../tests/diagnose_support/fixtures/public-test-root.pem").to_owned());
    assert!(storage::prepare(bad, &output).is_err());
    assert!(!output.exists());

    // Valid isolated_demo_http V2 produces a native owned closure (Store15 + Auth5),
    // zero legacy runner/viewer tokens, and zero ca-bundle.pem.
    storage::prepare(demo, &output).unwrap();
    assert!(output.join("closure/manifest.json").is_file());
    assert!(output.join("tenants.json").is_file());
    assert!(output.join("oidc.json").is_file());
    assert!(!output.join("ca-bundle.pem").exists());
    assert!(!output.join("tenants/ai-guard-demo/runner").exists());
    assert!(!output.join("tenants/ai-guard-demo/viewer").exists());

    // Resume on the completed installation is idempotent.
    storage::resume(&output).unwrap();

    // Opening the prepared installation through the native owned gateway fixture serves live OIDC.
    // Owned gateways intentionally refuse /auth/oidc/status and serve /auth/oidc/cli-profile.
    let state = native::open_owned_gateway_fixture(&output).unwrap();
    let router = crate::api::gateway_router(state);
    let status_response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/oidc/status")
                .header("origin", &expected_origin)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let profile_response = router
        .oneshot(
            Request::builder()
                .uri("/auth/oidc/cli-profile")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(profile_response.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(
        &profile_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(body["enabled"], serde_json::Value::Bool(true));
    assert_eq!(
        body["provider"]["issuer"],
        serde_json::Value::String(expected_issuer)
    );
    assert_eq!(
        body["provider"]["transport"]["kind"],
        serde_json::Value::String("isolated_demo_http".to_owned())
    );
}

mod native_oidc {
    use super::*;
    use crate::{
        control_fs::{Directory, PrivateFile},
        diagnostics::{
            DiagnoseArgs, build_report,
            catalogue::FindingCode,
            report::{InputName, LayoutKind, PreparationState, ReportV1},
        },
        human_authority::{
            HumanAuthorityClosureV1, HumanAuthorityFailure, HumanConfigurationFileKindV1,
            HumanSourceDescriptorV1, HumanSourceKindV1, HumanSourcesConfigurationV1,
            HumanTenantPublicPoliciesV1, OwnedHumanSources, ResolvedHumanControlPublicV1,
            ResolvedHumanOidcPublicV1, public_control_digest_v1, public_oidc_digest_v1,
            startup::{
                HumanOwnedSourceOptions, HumanOwnedStartupBundle, HumanOwnedStartupRequest,
                observe_human_storage_binding,
            },
        },
        identity::IdentityReceiptV1,
    };
    use clap::Parser;
    use rusqlite::{Connection, OpenFlags};
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::{
        cell::Cell,
        collections::BTreeMap,
        ffi::OsStr,
        io::ErrorKind,
        os::unix::fs::{MetadataExt, symlink},
    };

    const ROOT_PEM: &str =
        include_str!("../../tests/diagnose_support/fixtures/public-test-root.pem");

    fn input() -> Result<SetupManifestV2> {
        let example: Value = serde_json::from_str(include_str!(
            "../../docs/setup/sso/examples/gateway.https.json"
        ))?;
        let gateway: OidcGatewayConfigV1 = serde_json::from_value(example["gateway"].clone())?;
        let audit = &example["authentication_audit"];
        let tenants = [
            ("tenant-a", &["setup-test-a1", "setup-test-a2"][..]),
            ("tenant-b", &["setup-test-b1"][..]),
        ]
        .map(|(tenant, subjects)| SetupTenantV1 {
            tenant_id: tenant.into(),
            organization_id: format!("org-{tenant}"),
            worker_quota: Default::default(),
            identities: subjects
                .iter()
                .map(|&subject| SetupIdentityV1 {
                    principal: PrincipalRefV1::HumanOidc {
                        issuer: gateway.provider.issuer.clone(),
                        subject: subject.into(),
                    },
                    display_name: subject.into(),
                    capabilities: vec![HumanCapabilityV1::ReadMetadata],
                })
                .collect(),
        });
        Ok(SetupManifestV2 {
            version: 2,
            gateway,
            authentication_policy: serde_json::from_value(audit["policy"].clone())?,
            capacity_plan: serde_json::from_value(audit["capacity_plan"].clone())?,
            ca_bundle_pem: Some(ROOT_PEM.into()),
            tenants: Vec::from(tenants),
        })
    }

    #[test]
    fn v2_https_requires_an_explicit_ca_bundle_before_creating_any_files() -> Result<()> {
        let temporary = parent();
        assert!(entries(temporary.path()).is_empty());
        let mut manifest = input()?;
        manifest.ca_bundle_pem = None;
        let error = storage::prepare(manifest, &temporary.path().join("installation"))
            .expect_err("V2 HTTPS setup accepted a missing CA bundle");
        assert_eq!(
            error.to_string(),
            "V2 HTTPS setup requires an explicit public CA bundle in ca_bundle_pem"
        );
        assert!(entries(temporary.path()).is_empty());
        Ok(())
    }

    fn startup_request(
        root: &Path,
        manifest: PrivateFile,
        closure: &HumanAuthorityClosureV1,
        input: &SetupManifestV2,
    ) -> Result<HumanOwnedStartupRequest> {
        use HumanConfigurationFileKindV1::*;
        let expected = [
            (ControlConfiguration, "tenants.json"),
            (OidcConfiguration, "oidc.json"),
            (OidcTrustBundle, "ca-bundle.pem"),
        ];
        assert!(!root.join("technical-credentials.json").try_exists()?);
        assert_eq!(closure.configuration.files.len(), expected.len());
        let mut files = BTreeMap::new();
        for (binding, (kind, name)) in closure.configuration.files.iter().zip(expected) {
            let file = PrivateFile::open(&root.join(name), MAX_RECOVERY)?;
            assert_eq!(binding.kind, kind);
            assert!(binding.storage_binding == observe_human_storage_binding(file.path())?);
            files.insert(kind, file);
        }
        let oidc = ResolvedHumanOidcPublicV1::from_retained_trust(
            &input.gateway,
            &input.authentication_policy,
            Some(&input.capacity_plan),
            1,
            &files[&OidcTrustBundle],
        )?;
        let published_oidc = closure
            .configuration
            .oidc
            .as_ref()
            .context("missing OIDC configuration")?;
        assert_eq!(published_oidc.mapping_revision, 1);
        assert_eq!(
            published_oidc.public_config_digest,
            public_oidc_digest_v1(&oidc)?
        );
        let public = ResolvedHumanControlPublicV1::resolve(
            1,
            MAX_EVENTS,
            input
                .tenants
                .iter()
                .map(|tenant| HumanTenantPublicPoliciesV1 {
                    tenant_id: &tenant.tenant_id,
                    worker_quota: &tenant.worker_quota,
                    audit_capacity_policy: None,
                    workload_audit_policy: None,
                    relay_retention_policy: None,
                    source16_egress_limits: None,
                    held_create_policy: None,
                    session_reservation_policy: None,
                    session_recovery_policy: None,
                    session_control_recovery_policy: None,
                }),
            Some(oidc),
        )?;
        assert_eq!(closure.configuration.control_config_revision, 1);
        assert_eq!(
            closure.configuration.public_config_digest,
            public_control_digest_v1(&public)?
        );
        for tenant in &input.tenants {
            let directory = root.join("tenants").join(&tenant.tenant_id);
            assert!(!directory.join("runner").try_exists()?);
            assert!(!directory.join("viewer").try_exists()?);
        }
        let redactor = Redactor::new(vec![]);
        let sources = closure
            .sources
            .iter()
            .map(|source| {
                let options = match source.kind {
                    HumanSourceKindV1::TenantStore => {
                        let (capacity, workload, retention) = source
                            .tenant_id
                            .as_deref()
                            .and_then(|tenant| public.tenant_store_policies(tenant))
                            .context("missing tenant policies")?;
                        HumanOwnedSourceOptions::TenantStore {
                            redactor: redactor.clone(),
                            max_events: MAX_EVENTS,
                            workload: workload.clone(),
                            capacity: capacity.clone(),
                            retention: retention.clone(),
                        }
                    }
                    HumanSourceKindV1::AuthenticationLedger => {
                        HumanOwnedSourceOptions::AuthenticationLedger {
                            redactor: redactor.clone(),
                            policy: input.authentication_policy.clone(),
                            capacity_plan: input.capacity_plan.clone(),
                        }
                    }
                };
                Ok((source.source_id, options))
            })
            .collect::<Result<_>>()?;
        Ok(HumanOwnedStartupRequest {
            manifest,
            configuration: HumanSourcesConfigurationV1::new(
                closure.sources.clone(),
                closure.configuration.clone(),
                files.into_iter().collect(),
            )?,
            sources,
        })
    }

    fn read_only(path: &Path) -> Result<Connection> {
        Ok(Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?)
    }

    // Inspect after the owned bundle drops. The hashes are read at the marker
    // sequences from the actual ledgers, independently of the published JSON.
    fn durable_incarnation(source: &HumanSourceDescriptorV1) -> Result<(Uuid, u64)> {
        let (format, stored_version, sequence_key, query) = match source.kind {
            HumanSourceKindV1::TenantStore => (
                15,
                15,
                "seq",
                "SELECT s.snapshot_json,e.hash FROM review_authority_meta s JOIN events e ON e.seq=?1 WHERE s.singleton=1",
            ),
            HumanSourceKindV1::AuthenticationLedger => {
                assert_eq!(source.authority_marker_receipt.seq, 3);
                (
                    5,
                    1_000_006,
                    "sequence",
                    "SELECT s.snapshot_json,e.hash FROM authentication_source_authority s JOIN authentication_entries e ON e.seq=?1 WHERE s.singleton=1",
                )
            }
        };
        assert_eq!(source.required_format, format);
        let db = read_only(&source.storage_binding.path())?;
        let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        assert_eq!(version, stored_version);
        let marker = &source.authority_marker_receipt;
        let (snapshot, hash): (String, String) =
            db.query_row(query, [marker.seq], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let snapshot: Value = serde_json::from_str(&snapshot)?;
        let anchor = &snapshot["anchor"];
        assert_eq!(anchor["version"], 2);
        assert!(anchor.get("migration_id").is_none() && anchor.get("from_format").is_none());
        assert_eq!(
            anchor["installation_id"],
            source.installation_id.to_string()
        );
        assert_eq!(anchor["source_id"], source.source_id.to_string());
        assert_eq!(
            anchor["durable_namespace_id"],
            source.durable_namespace_id.to_string()
        );
        assert_eq!(snapshot["anchor_receipt"][sequence_key], marker.seq);
        assert_eq!(snapshot["anchor_receipt"]["hash"], marker.hash);
        assert_eq!(hash, marker.hash);
        let current = &snapshot["incarnation"][0];
        Ok((
            serde_json::from_value(current["owner_incarnation"].clone())?,
            current["revision"]
                .as_u64()
                .context("missing durable incarnation revision")?,
        ))
    }

    #[derive(Deserialize)]
    struct Completion {
        version: u32,
        installation_id: Uuid,
        input_sha256: String,
        closure_id: Uuid,
        closure_digest: String,
        tenants: Vec<CompletedTenant>,
    }

    #[derive(Deserialize)]
    struct CompletedTenant {
        tenant_id: String,
        control_namespace_uuid: Uuid,
        receipts: Vec<IdentityReceiptV1>,
    }

    fn check_identity_receipts(
        path: &Path,
        tenant: &SetupTenantV1,
        receipts: &[IdentityReceiptV1],
    ) -> Result<()> {
        let db = read_only(path)?;
        let count: i64 =
            db.query_row("SELECT count(*) FROM identity_operations", [], |r| r.get(0))?;
        assert_eq!(receipts.len(), tenant.identities.len() * 2);
        assert_eq!(count, i64::try_from(receipts.len())?);
        for identity in &tenant.identities {
            let (account, membership): (i64, i64) = db.query_row(
                "SELECT a.event_seq,m.event_seq FROM identity_accounts a JOIN identity_memberships m USING(principal_key)
                 WHERE a.principal_key=?1 AND m.organization_scope=?2 AND m.active=1",
                rusqlite::params![identity.principal.key()?, tenant.organization_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            for sequence in [account, membership] {
                let receipt = receipts
                    .iter()
                    .find(|r| r.audit_seq == sequence)
                    .context("missing subject receipt")?;
                let (operation, input_hash, hash, revision): (String, String, String, i64) = db.query_row(
                    "SELECT o.operation_id,o.input_hash,e.hash,json_extract(e.payload,'$.data.authorization_revision')
                     FROM identity_operations o JOIN events e ON e.seq=o.event_seq WHERE e.seq=?1",
                    [sequence], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
                assert_eq!(receipt.version, 1);
                assert_eq!(receipt.operation_id, operation);
                assert_eq!(receipt.input_hash, input_hash);
                assert_eq!(receipt.audit_hash, hash);
                assert_eq!(receipt.authorization_revision, u64::try_from(revision)?);
            }
        }
        Ok(())
    }

    fn check_committed_setup(
        root: &Path,
        input: &SetupManifestV2,
        closure: &HumanAuthorityClosureV1,
    ) -> Result<Uuid> {
        let complete: Completion =
            serde_json::from_slice(&fs::read(root.join("completion.json"))?)?;
        assert_eq!(complete.version, 3);
        assert_eq!(complete.installation_id, closure.installation_id);
        assert_eq!(
            complete.input_sha256,
            hex::encode(Sha256::digest(serde_json::to_vec(input)?))
        );
        assert_eq!(complete.closure_id, closure.closure_id);
        assert_eq!(complete.closure_digest, closure.closure_digest);
        assert!(fs::read(root.join("ca-bundle.pem"))?.as_slice() == ROOT_PEM.as_bytes());
        assert_eq!(closure.sources.len(), input.tenants.len() + 1);
        assert_eq!(complete.tenants.len(), input.tenants.len());
        let mut original_owners = BTreeSet::new();
        for source in &closure.sources {
            assert_eq!(source.installation_id, closure.installation_id);
            let path = match source.kind {
                HumanSourceKindV1::TenantStore => {
                    let tenant = input
                        .tenants
                        .iter()
                        .find(|tenant| Some(&tenant.tenant_id) == source.tenant_id.as_ref())
                        .context("unexpected Store tenant")?;
                    let completed = complete
                        .tenants
                        .iter()
                        .find(|t| t.tenant_id == tenant.tenant_id)
                        .context("missing tenant completion")?;
                    assert_eq!(
                        completed.control_namespace_uuid,
                        source.durable_namespace_id
                    );
                    let path = root
                        .join("tenants")
                        .join(&tenant.tenant_id)
                        .join("audit.sqlite");
                    check_identity_receipts(&path, tenant, &completed.receipts)?;
                    path
                }
                HumanSourceKindV1::AuthenticationLedger => root.join("authentication.sqlite"),
            };
            assert!(source.storage_binding == observe_human_storage_binding(&path)?);
            let (owner, revision) = durable_incarnation(source)?;
            assert_eq!(revision, 1);
            assert!(!owner.is_nil());
            original_owners.insert(owner);
        }
        assert_eq!(original_owners.len(), 1);
        Ok(*original_owners.first().context("missing setup owner")?)
    }

    thread_local! {
        static CONTENDED_STAGE: Cell<Option<Uuid>> = const { Cell::new(None) };
    }

    fn reject_unpublished_manifest(
        root: &Path,
        candidate: &PrivateFile,
        closure: &HumanAuthorityClosureV1,
    ) -> Result<()> {
        let parents: BTreeSet<_> = closure
            .sources
            .iter()
            .map(|source| source.storage_binding.parent_path.as_path())
            .chain(candidate.path().parent())
            .collect();
        let inventory = || parents.iter().map(|path| entries(path)).collect::<Vec<_>>();
        let before = inventory();
        let manifest = PrivateFile::open(candidate.path(), MAX_RECOVERY)?;
        candidate.revalidate()?;
        assert!(
            manifest.bytes() == candidate.bytes()
                && HumanAuthorityClosureV1::from_bytes(manifest.bytes())? == *closure
        );
        let request = startup_request(root, manifest, closure, &input()?)?;
        let error = HumanOwnedStartupBundle::open_native_sqlite(request)
            .err()
            .context("ordinary startup accepted an unpublished manifest")?;
        assert_eq!(
            error.downcast_ref::<HumanAuthorityFailure>(),
            Some(&HumanAuthorityFailure::ConfigurationMismatch)
        );
        assert_eq!(inventory(), before);
        Ok(())
    }

    fn check_stage_owner(
        root: &Directory,
        staged: &PrivateFile,
        expected: &HumanAuthorityClosureV1,
    ) -> Result<()> {
        root.require_absent_child("closure")?;
        let path = root
            .path()
            .join(format!("closure-stage-{}", expected.closure_id))
            .join("manifest.json");
        assert_eq!(staged.path(), path);
        let reopened = PrivateFile::open(&path, MAX_RECOVERY)?;
        staged.revalidate()?;
        let closure = HumanAuthorityClosureV1::from_bytes(reopened.bytes())?;
        assert!(closure == *expected && reopened.bytes() == staged.bytes());
        let request = startup_request(root.path(), reopened, &closure, &input()?)?;
        assert_eq!(
            OwnedHumanSources::acquire(request.manifest, request.configuration).err(),
            Some(HumanAuthorityFailure::OwnerContended)
        );
        assert!(
            CONTENDED_STAGE
                .with(|seen| seen.replace(Some(closure.closure_id)))
                .is_none()
        );
        Ok(())
    }

    #[derive(Parser)]
    struct DiagnoseCommand {
        #[command(flatten)]
        options: DiagnoseArgs,
    }

    async fn native_diagnostic(
        root: &Path,
        preparation: Option<PreparationState>,
        code: FindingCode,
    ) -> Result<ReportV1> {
        let command = DiagnoseCommand::try_parse_from([
            OsStr::new("ai-guard-diagnose"),
            OsStr::new("--installation-dir"),
            root.as_os_str(),
        ])?;
        let report = build_report(&command.options).await?;
        let layout = report
            .layouts
            .iter()
            .find(|layout| layout.input == InputName::InstallationDir)
            .context("missing installation layout")?;
        assert_eq!(layout.kind, LayoutKind::NativeOidcInstallation);
        assert_eq!(layout.preparation, preparation);
        assert!(report.findings.iter().any(|finding| finding.code == code));
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.code != FindingCode::LayoutPreparedInstallation)
        );
        Ok(report)
    }

    #[tokio::test]
    async fn https_setup_publishes_both_store15s_and_auth5_with_their_native_receipts() -> Result<()>
    {
        let temporary = parent();
        let root = temporary.path().join("installation");
        let input = input()?;
        let input_file = crate::control_fs::Directory::open_existing(temporary.path())?
            .persistent_create("input.json", &serde_json::to_vec(&input)?)?;
        native::BEFORE_CLOSURE_SETUP_OWNER.with(|hook| {
            assert!(
                hook.replace(Some(|root, staged, closure| {
                    root.require_absent_child("closure")?;
                    let stage = root
                        .path()
                        .join(format!("closure-stage-{}", closure.closure_id));
                    assert_eq!(staged.path(), stage.join("manifest.json"));
                    reject_unpublished_manifest(root.path(), staged, closure)
                }))
                .is_none()
            );
        });
        native::BEFORE_CLOSURE_PUBLICATION.with(|hook| {
            assert!(hook.replace(Some(check_stage_owner)).is_none());
        });
        crate::setup::execute(SetupArgs {
            command: SetupCommand::Prepare(PrepareArgs {
                input: input_file.path().to_owned(),
                output_dir: root.clone(),
                demo_defaults: false,
            }),
        })?;
        let manifest = PrivateFile::open(&root.join("closure/manifest.json"), MAX_RECOVERY)?;
        let closure = HumanAuthorityClosureV1::from_bytes(manifest.bytes())?;
        assert!(native::BEFORE_CLOSURE_SETUP_OWNER.with(|hook| hook.get().is_none()));
        assert_eq!(CONTENDED_STAGE.with(Cell::take), Some(closure.closure_id));
        let initial_owner = check_committed_setup(&root, &input, &closure)?;
        let report = native_diagnostic(
            &root,
            Some(PreparationState::PublicationVisible),
            FindingCode::LayoutNativeOidcPublicationVisible,
        )
        .await?;
        assert_eq!(
            report
                .topology
                .context("missing registry topology")?
                .tenant_count,
            2
        );
        let command = DiagnoseCommand::try_parse_from([
            OsStr::new("ai-guard-diagnose"),
            OsStr::new("--installation-dir"),
            root.as_os_str(),
            OsStr::new("--gateway-ca-file"),
            manifest.path().as_os_str(),
        ])?;
        let report = build_report(&command.options).await?;
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == FindingCode::TrustCaReferenceIsACredentialReference)
        );
        crate::setup::execute(SetupArgs {
            command: SetupCommand::Resume(ResumeArgs {
                recovery_dir: root.clone(),
                confirm_control_stopped: true,
            }),
        })?;
        let unrelated = parent();
        let copy = Directory::open_existing(unrelated.path())?
            .exclusive_child("closure")?
            .persistent_create("manifest.json", manifest.bytes())?;
        reject_unpublished_manifest(&root, &copy, &closure)?;
        for source in &closure.sources {
            assert_eq!(durable_incarnation(source)?, (initial_owner, 1));
        }
        let request = startup_request(&root, manifest, &closure, &input)?;
        let opened = {
            use crate::control_fs::cost_probe::{EXCLUSIVE, Measurement, Operation};
            let published = root.join("closure");
            let ancestors = u64::try_from(published.ancestors().count())?;
            let _exclusive = EXCLUSIVE.lock().await;
            let measurement = Measurement::start(&published).expect("measure published closure");
            let opened = HumanOwnedStartupBundle::open_native_sqlite(request)?;
            let snapshot = measurement
                .finish()
                .expect("finish published closure measurement");
            let sync = snapshot.metric(Operation::DirectorySyncAll);
            assert_eq!(sync.calls, ancestors);
            assert_eq!(sync.succeeded, ancestors);
            assert_eq!(sync.failed, 0);
            assert_eq!(sync.abandoned, 0);
            assert_eq!(snapshot.outstanding, 0);
            opened
        };
        assert_eq!(opened.stores.len(), 2);
        assert!(opened.authentication.is_some());
        let owner = opened.owner.incarnation();
        assert!(!owner.is_nil() && owner != initial_owner);
        drop(opened);
        for source in &closure.sources {
            assert_eq!(durable_incarnation(source)?, (owner, 2));
        }
        Ok(())
    }

    type FileFingerprint = (u64, u64, [u8; 32]);

    fn fingerprint(path: &Path) -> Result<Option<FileFingerprint>> {
        match fs::symlink_metadata(path) {
            Ok(facts) => {
                ensure!(facts.is_file(), "expected regular retained file");
                Ok(Some((
                    facts.dev(),
                    facts.ino(),
                    Sha256::digest(fs::read(path)?).into(),
                )))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    #[test]
    fn historical_v2_https_resume_preserves_the_intent_at_staged_and_final_paths() -> Result<()> {
        use std::io::Write;

        let temporary = parent();
        let output = temporary.path().join("installation");
        storage::FAIL_AFTER_INTENT.with(|flag| flag.set(true));
        let interruption = storage::prepare(super::legacy(), &output).unwrap_err();
        assert!(
            interruption.chain().any(
                |cause| cause.to_string() == "injected failure after real durable setup intent"
            )
        );
        let stage = fs::read_dir(temporary.path())?
            .next()
            .transpose()?
            .context("missing historical setup stage")?
            .path();
        let directory = Directory::open_existing(&stage)?;
        let mut intent: Preparation = storage::read(&directory, "preparation.json")?
            .context("missing durable setup intent")?;
        assert_eq!(intent.version, 1);
        assert_eq!(intent.stage_path, stage);
        assert!(intent.native_owned.is_none());
        intent.version = 2;
        intent.manifest = super::manifest().into();
        intent.authentication_namespace_id = Some(Uuid::new_v4());

        // Reconstruct the public HTTPS fields of the historical V2 fixture.
        // Its operation IDs, credentials and all physical bindings stay as generated.
        let https = input()?;
        let common = &mut intent.manifest.common;
        common.gateway = https.gateway;
        common.authentication_policy = https.authentication_policy;
        assert!(common.ca_bundle_pem.is_none());
        for identity in common.tenants.iter_mut().flat_map(|t| &mut t.identities) {
            let PrincipalRefV1::HumanOidc { issuer, .. } = &mut identity.principal else {
                anyhow::bail!("fixture requires an OIDC principal");
            };
            issuer.clone_from(&common.gateway.provider.issuer);
        }
        intent.manifest.validate()?;
        intent.input_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(&intent.manifest)?));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(stage.join("preparation.json"))?;
        file.write_all(&storage::bytes(&intent)?)?;
        file.sync_all()?;
        drop(file);
        directory.sync()?;
        drop(directory);

        let names = entries(&stage);
        assert_eq!(
            names,
            BTreeSet::from(
                ["preparation.json", "secret-material.json"].map(std::ffi::OsString::from)
            )
        );
        let capture = |path: &Path| {
            names
                .iter()
                .map(|name| fingerprint(&path.join(name))?.context("missing retained file"))
                .collect::<Result<Vec<_>>>()
        };
        let before = capture(&stage)?;
        let verify_refusal = |path: &Path| -> Result<()> {
            let siblings = entries(temporary.path());
            let refusal = storage::resume(path).expect_err("historical HTTPS setup resumed");
            assert_eq!(
                refusal.to_string(),
                "historical V2 HTTPS setup requires a new destination. Preserve this directory and run setup prepare"
            );
            assert_eq!(entries(temporary.path()), siblings);
            assert_eq!(entries(path), names);
            assert!(
                storage::NativeIdentity::directory(&Directory::open_existing(path)?)?
                    == intent.directory
            );
            assert!(capture(path)? == before, "retained setup file changed");
            Ok(())
        };
        verify_refusal(&stage)?;
        assert!(!output.try_exists()?);

        // Move the same pre-SQLite fixture to its final name to exercise that
        // recovery location independently of any completed database.
        fs::rename(&stage, &output)?;
        verify_refusal(&output)?;
        assert!(!stage.try_exists()?);
        Ok(())
    }

    #[test]
    fn https_setup_confirms_a_visible_rename_without_reopening_sources() -> Result<()> {
        let temporary = parent();
        let root = temporary.path().join("installation");
        let input = input()?;
        crate::control_fs::publication::FAIL_AFTER_RENAME.with(|cut| cut.set(true));
        let failure = storage::prepare(input.clone(), &root).unwrap_err();
        assert!(failure.chain().any(|cause| {
            cause.to_string() == "native setup closure publication durability is unknown"
        }));

        let manifest = root.join("closure/manifest.json");
        let closure = HumanAuthorityClosureV1::from_bytes(&fs::read(&manifest)?)?;
        let owner = check_committed_setup(&root, &input, &closure)?;
        let mut files = vec![
            manifest,
            root.join("closure/setup-completion.json"),
            root.join("completion.json"),
            root.join("preparation.json"),
        ];
        for source in &closure.sources {
            let main = source.storage_binding.path();
            for suffix in ["-journal", "-wal", "-shm"] {
                let mut companion = main.as_os_str().to_os_string();
                companion.push(suffix);
                files.push(companion.into());
            }
            files.push(main);
        }
        let before = files
            .iter()
            .map(|path| fingerprint(path))
            .collect::<Result<Vec<_>>>()?;

        assert_eq!(storage::resume(&root)?, root);
        for (path, expected) in files.iter().zip(before) {
            assert_eq!(fingerprint(path)?, expected);
        }
        for source in &closure.sources {
            assert_eq!(durable_incarnation(source)?, (owner, 1));
        }
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_https_setup_preserves_committed_sources_and_refuses_to_publish_on_retry()
    -> Result<()> {
        let temporary = parent();
        let root = temporary.path().join("installation");
        let input = input()?;
        native::FAIL_BEFORE_CLOSURE.with(|hook| hook.set(true));
        assert!(storage::prepare(input.clone(), &root).is_err());
        assert!(!root.join("closure").try_exists()?);
        let journal: Value = serde_json::from_slice(&fs::read(root.join("preparation.json"))?)?;
        assert_eq!(journal["version"], 3);
        assert_eq!(journal["manifest"]["version"], 2);
        assert_eq!(journal["native_owned"]["control_revision"], 1);
        assert_eq!(journal["native_owned"]["mapping_revision"], 1);
        let closure_id: Uuid =
            serde_json::from_value(journal["native_owned"]["closure_id"].clone())?;
        let staged = root.join(format!("closure-stage-{closure_id}/manifest.json"));
        let closure = HumanAuthorityClosureV1::from_bytes(&fs::read(&staged)?)?;
        assert_eq!(closure.closure_id, closure_id);
        assert_eq!(
            journal["installation_id"],
            closure.installation_id.to_string()
        );

        let staged_completion = staged.with_file_name("setup-completion.json");
        let mut files = vec![staged, staged_completion];
        for name in [
            NATIVE_OIDC_SETUP_MARKER,
            "preparation.json",
            "secret-material.json",
            "completion.json",
            "tenants.json",
            "oidc.json",
            "ca-bundle.pem",
            "authentication.sqlite",
        ] {
            files.push(root.join(name));
        }
        assert!(!root.join("technical-credentials.json").try_exists()?);
        for tenant in &input.tenants {
            let directory = root.join("tenants").join(&tenant.tenant_id);
            assert!(!directory.join("runner").try_exists()?);
            assert!(!directory.join("viewer").try_exists()?);
            files.push(directory.join("audit.sqlite"));
        }
        let mut before = Vec::new();
        for path in files {
            let original = fingerprint(&path)?.context("missing committed setup file")?;
            if path.extension().is_some_and(|ext| ext == "sqlite") {
                for suffix in ["-wal", "-shm", "-journal"] {
                    let mut name = path.as_os_str().to_owned();
                    name.push(suffix);
                    let sidecar = PathBuf::from(name);
                    before.push((sidecar.clone(), fingerprint(&sidecar)?));
                }
            }
            before.push((path, Some(original)));
        }
        let unchanged = || -> Result<()> {
            assert!(!root.join("closure").try_exists()?);
            for (path, expected) in &before {
                assert!(
                    fingerprint(path)? == *expected,
                    "retained file changed: {}",
                    path.display()
                );
            }
            Ok(())
        };
        assert!(root.join("completion.json").try_exists()?);
        let report = native_diagnostic(
            &root,
            Some(PreparationState::Incomplete),
            FindingCode::LayoutNativeOidcPreparationIncomplete,
        )
        .await?;
        assert!(report.mode.files_read_for_content.is_empty());
        unchanged()?;
        assert!(storage::prepare(input.clone(), &root).is_err());
        unchanged()?;
        assert!(storage::resume(&root).is_err());
        unchanged()?;
        // Read the SQLite projections only after measuring both refusals.
        check_committed_setup(&root, &input, &closure)?;

        // Measure the actual marker, first incarnation and encoded receipt.
        // The gateway incarnations add the previous receipt in place of null.
        let db = read_only(&root.join("authentication.sqlite"))?;
        let (marker_bytes, incarnation_bytes, receipt_bytes): (i64, i64, i64) = db.query_row(
            "SELECT length(CAST(m.payload AS BLOB)), length(CAST(i.payload AS BLOB)),
                    length(CAST(json_extract(a.snapshot_json, '$.incarnation[1]') AS BLOB))
             FROM authentication_entries m JOIN authentication_entries i ON i.seq=4
             JOIN authentication_source_authority a ON a.singleton=1 WHERE m.seq=3",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        drop(db);
        assert!(marker_bytes > 0 && incarnation_bytes > 0 && receipt_bytes > 4);
        let bytes_for_startup = u64::try_from(
            marker_bytes + incarnation_bytes + 2 * (incarnation_bytes + receipt_bytes - 4),
        )?;
        let ample = input.capacity_plan.unscoped.max_serialized_bytes;
        assert!(ample >= bytes_for_startup);
        let empty = parent();
        let target = empty.path().join("installation");
        for (records, bytes) in [(0, ample), (3, ample), (4, bytes_for_startup - 1)] {
            let mut unfunded = input.clone();
            unfunded.capacity_plan.unscoped = AuthenticationCapacityV1 {
                max_records: records,
                max_serialized_bytes: bytes,
            };
            AuthenticationAudit::validate_new_v4(
                Uuid::from_u128(1),
                &unfunded.authentication_policy,
                &unfunded.capacity_plan,
                &Redactor::new(vec![]),
            )?;
            let error = storage::prepare(unfunded, &target).unwrap_err();
            assert!(matches!(
                error.downcast_ref(),
                Some(crate::audit::authentication::AuthenticationAuditFailureV1::Capacity)
            ));
            assert!(
                entries(empty.path()).is_empty(),
                "unfunded Auth5 setup created artifacts"
            );
        }
        let mut funded = input.clone();
        funded.capacity_plan.unscoped = AuthenticationCapacityV1 {
            max_records: 4,
            max_serialized_bytes: bytes_for_startup,
        };
        assert_eq!(storage::prepare(funded.clone(), &target)?, target);
        let manifest = target.join("closure/manifest.json");
        let closure = HumanAuthorityClosureV1::from_bytes(&fs::read(&manifest)?)?;
        for revision in [2, 3] {
            let request = startup_request(
                &target,
                PrivateFile::open(&manifest, MAX_RECOVERY)?,
                &closure,
                &funded,
            )?;
            let opened = HumanOwnedStartupBundle::open_native_sqlite(request)?;
            let owner = opened.owner.incarnation();
            drop(opened);
            for source in &closure.sources {
                assert_eq!(durable_incarnation(source)?, (owner, revision));
            }
        }
        let db = read_only(&target.join("authentication.sqlite"))?;
        let actual: (i64, i64) = db.query_row(
            "SELECT count(*), sum(length(CAST(payload AS BLOB)))
             FROM authentication_entries WHERE seq BETWEEN 3 AND 6",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        assert_eq!(actual, (4, i64::try_from(bytes_for_startup)?));

        let mut oversized = input;
        oversized.tenants[0].identities = (0..1500)
            .map(|index| SetupIdentityV1 {
                principal: PrincipalRefV1::HumanOidc {
                    issuer: oversized.gateway.provider.issuer.clone(),
                    subject: format!("u{index}"),
                },
                display_name: "u".into(),
                capabilities: Vec::new(),
            })
            .collect();
        let oversized = SetupManifest::from(oversized);
        oversized.validate()?;
        let empty = parent();
        let error = storage::prepare(oversized, &empty.path().join("installation")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "native setup completion exceeds its bound"
        );
        assert!(entries(empty.path()).is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn diagnostic_recognizes_native_setup_before_envelope_and_refuses_linked_markers()
    -> Result<()> {
        let temporary = parent();
        let root = temporary.path().join("installation");
        storage::FAIL_AFTER_INTENT.with(|hook| hook.set(true));
        assert!(storage::prepare(input()?, &root).is_err());
        let marker = root.join(NATIVE_OIDC_SETUP_MARKER);
        let metadata = fs::symlink_metadata(&marker)?;
        assert!(metadata.is_file());
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.len(), 0);
        assert!(root.join("preparation.json").try_exists()?);
        assert!(!root.join("technical-credentials.json").try_exists()?);
        native_diagnostic(
            &root,
            Some(PreparationState::Incomplete),
            FindingCode::LayoutNativeOidcPreparationIncomplete,
        )
        .await?;

        let parent = crate::control_fs::Directory::open_existing(temporary.path())?;
        let other = parent.exclusive_child("other")?;
        other.persistent_create("manifest.json", b"")?;
        symlink(other.path(), root.join("closure"))?;
        native_diagnostic(
            &root,
            None,
            FindingCode::LayoutNativeOidcPublicationUnavailable,
        )
        .await?;

        // Both historical names are present. The linked native marker must
        // still prevent the legacy complete classification.
        let directory = crate::control_fs::Directory::open_existing(&root)?;
        directory.persistent_create("completion.json", b"")?;
        fs::remove_file(root.join("closure"))?;
        fs::remove_file(&marker)?;
        symlink("absent", marker)?;
        native_diagnostic(
            &root,
            None,
            FindingCode::LayoutNativeOidcPublicationUnavailable,
        )
        .await?;
        Ok(())
    }
}
