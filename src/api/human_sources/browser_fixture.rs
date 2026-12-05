//! Opt-in Linux browser QA over the real owned gateway and dashboard.
//! No business runtime, external service, debug HTTP route or mock backend.
#![cfg(test)]
use super::*;
use crate::audit::identity::projection::Record as IdentityAuditRecord;
use crate::control_fs::{Directory, PrivateFile};
use crate::human_authority::native_fixture::NativeOpened;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

#[path = "browser_fixture/egress.rs"]
mod egress;

const ENABLE: &str = "AI_GUARD_OWNED_BROWSER_FIXTURE";
const WORKER_MODE: &str = "run-workers-v1";
const USAGE_MODE: &str = "run-usage-v1";
const MEMBERSHIP_MODE: &str = "run-membership-v1";
const GRANT_MODE: &str = "run-grants-v1";
const READ_BUDGET_429_MODE: &str = "run-read-budget-429-v1";
const DIST: &str = "AI_GUARD_OWNED_BROWSER_DIST";
const CONTROL: &str = "AI_GUARD_OWNED_BROWSER_CONTROL";
const SECONDS: &str = "AI_GUARD_OWNED_BROWSER_SECONDS";
const COMMAND_LIMIT: u16 = 32;
const COMMAND_BYTES: usize = 512;
const RECEIPT_LIMIT: usize = 1_000;
const WORKER_RECEIPT_KIND: &str = "control.identity.workers.access";
const OUTPUT_BYTES: usize = 512 * 1024;
const RESOURCE: &str = "owned-browser-session-b";
const MEMBER_DISPLAY_NAME: &str = "Synthetic browser member";
const PRIVATE_CONTENT: &str = "owned-browser-private-content-must-not-appear-in-metadata";
const CLOSE_RESERVE: Duration = Duration::from_secs(20);

struct Config {
    dist: PathBuf,
    root: Directory,
    commands: Directory,
    acknowledgements: Directory,
    seconds: u64,
}

impl Config {
    fn load(opt_in: &str) -> Result<Self> {
        ensure!(
            std::env::var(ENABLE).is_ok_and(|mode| mode == opt_in),
            "owned browser fixture requires its explicit opt-in"
        );
        let dist = absolute_env(DIST)?;
        ensure!(
            std::fs::canonicalize(&dist)? == dist,
            "frontend dist must have no path aliases or symbolic links"
        );
        let index = std::fs::symlink_metadata(dist.join("index.html"))?;
        ensure!(
            index.is_file() && !index.file_type().is_symlink(),
            "frontend dist requires a real index.html"
        );
        let control = absolute_env(CONTROL)?;
        let temporary = std::fs::canonicalize(std::env::temp_dir())?;
        ensure!(
            control != temporary && control.starts_with(&temporary),
            "control root must be dedicated under TMPDIR"
        );
        ensure!(
            !control.starts_with(&dist) && !dist.starts_with(&control),
            "private controls and served dist must be separate"
        );
        let root = Directory::open_existing(&control)?;
        ensure!(
            root.persistent_entries(1)?.is_empty(),
            "control root must be new and empty"
        );
        let seconds = match std::env::var(SECONDS) {
            Ok(value) => value.parse::<u64>().context("invalid fixture seconds")?,
            Err(std::env::VarError::NotPresent) => 180,
            Err(_) => bail!("fixture seconds must be UTF-8"),
        };
        ensure!(
            (30..=600).contains(&seconds),
            "fixture seconds must be between 30 and 600"
        );
        let commands = root
            .persistent_child("commands", true)?
            .context("command directory absent")?;
        let acknowledgements = root
            .persistent_child("acks", true)?
            .context("ack directory absent")?;
        Ok(Self {
            dist,
            root,
            commands,
            acknowledgements,
            seconds,
        })
    }
}

fn absolute_env(name: &str) -> Result<PathBuf> {
    let path = PathBuf::from(std::env::var_os(name).context("required fixture path is absent")?);
    ensure!(path.is_absolute(), "fixture paths must be absolute");
    let normalized = crate::control_fs::absolute_path(&path)?;
    ensure!(
        path == normalized,
        "fixture paths must be normalized without parent traversal"
    );
    Ok(path)
}

fn publish_bytes(directory: &Directory, name: &str, bytes: &[u8]) -> Result<PrivateFile> {
    ensure!(
        bytes.len() <= OUTPUT_BYTES,
        "fixture output exceeds its bound"
    );
    let file = directory.persistent_create(name, bytes)?;
    file.persistent_sync()?;
    directory.sync()?;
    Ok(file)
}

fn publish(directory: &Directory, name: &str, value: &impl Serialize) -> Result<PrivateFile> {
    publish_bytes(directory, name, &serde_json::to_vec(value)?)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    LockOwnSqlite,
    UnlockOwnSqlite,
    Stop,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    version: u32,
    sequence: u16,
    action: Action,
}

fn decode(bytes: &[u8], expected: u16) -> Result<Command> {
    ensure!(
        bytes.len() <= COMMAND_BYTES,
        "fixture command exceeds 512 bytes"
    );
    // Serde diagnostics can echo an unknown action value. Do not propagate
    // untrusted command bytes into libtest stdout/stderr.
    let command: Command = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("invalid closed fixture command"))?;
    ensure!(
        command.version == 1
            && command.sequence == expected
            && (1..=COMMAND_LIMIT).contains(&expected),
        "invalid fixture command version or sequence"
    );
    Ok(command)
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum AckStatus {
    Locked,
    Unlocked,
    Stopping,
    Rejected,
}

#[derive(Serialize)]
struct Ack<'a> {
    version: u32,
    sequence: u16,
    action: Action,
    command_sha256: &'a str,
    status: AckStatus,
    own_sqlite_locked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
}

#[derive(Default)]
struct OwnSqliteLock(Option<rusqlite::Connection>);

impl OwnSqliteLock {
    fn acquire(&mut self, path: &Path) -> Result<(AckStatus, Option<&'static str>)> {
        if self.0.is_some() {
            return Ok((AckStatus::Rejected, Some("already_locked")));
        }
        let connection = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        // Wait briefly for an in-flight gateway SSE receipt transaction to
        // commit before taking the simulated external SQLite write lock.
        connection.busy_timeout(Duration::from_secs(3))?;
        if let Err(error) = connection.execute_batch("BEGIN IMMEDIATE") {
            if matches!(&error, rusqlite::Error::SqliteFailure(code, _) if matches!(code.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked))
            {
                return Ok((AckStatus::Rejected, Some("own_sqlite_busy")));
            }
            return Err(error.into());
        }
        ensure!(
            !connection.is_autocommit(),
            "fixture lock was not established"
        );
        self.0 = Some(connection);
        Ok((AckStatus::Locked, None))
    }

    fn release(&mut self) -> Result<bool> {
        let Some(connection) = self.0.take() else {
            return Ok(false);
        };
        connection.execute_batch("ROLLBACK")?;
        ensure!(connection.is_autocommit(), "fixture lock was not released");
        Ok(true)
    }
}

impl Drop for OwnSqliteLock {
    fn drop(&mut self) {
        if let Some(connection) = self.0.take() {
            let _ = connection.execute_batch("ROLLBACK");
        }
    }
}

struct Servers {
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<std::io::Result<()>>>,
    human: GatewayHumanRetirement,
    control: GatewayControlRecoveryRetirementV2,
    closed: bool,
}

impl Servers {
    fn new(state: &GatewayState) -> Result<Self> {
        let (stop, _) = watch::channel(false);
        Ok(Self {
            stop,
            tasks: Vec::new(),
            human: state
                .human_retirement()
                .context("owned retirement absent")?,
            control: state.control_recovery_retirement(),
            closed: false,
        })
    }

    async fn bind(&mut self, router: Router) -> Result<std::net::SocketAddr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut stopped = self.stop.subscribe();
        self.tasks.push(tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = stopped.wait_for(|stop| *stop).await;
                })
                .await
        }));
        Ok(address)
    }

    async fn close(&mut self) -> Result<()> {
        self.human.retire();
        self.control.retire();
        self.stop.send_replace(true);
        let mut failed = false;
        for task in &mut self.tasks {
            match tokio::time::timeout(Duration::from_secs(5), &mut *task).await {
                Ok(Ok(Ok(()))) => {}
                Ok(_) => {
                    failed = true;
                }
                Err(_) => {
                    failed = true;
                    task.abort();
                    let _ = tokio::time::timeout(Duration::from_secs(1), &mut *task).await;
                }
            }
        }
        self.tasks.clear();
        let drain = tokio::time::timeout(Duration::from_secs(5), self.human.drain()).await;
        self.closed = !failed && matches!(drain, Ok(Ok(()))) && self.control.drained();
        ensure!(
            self.closed,
            "fixture server shutdown or real owner drain was not established"
        );
        Ok(())
    }
}

impl Drop for Servers {
    fn drop(&mut self) {
        self.human.retire();
        self.control.retire();
        self.stop.send_replace(true);
        // Emergency cleanup never leaves a listening test task detached. It
        // does not manufacture CLOSED or claim the real owner drain succeeded.
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixtureMode {
    Journal,
    ReadBudget429,
    Workers,
    Usage,
    Membership,
    Grant,
}

enum FixtureSeed {
    Journal(Vec<String>),
    Worker {
        worker_id: String,
        attempt_id: String,
        session_id: String,
    },
    Usage {
        worker_id: String,
        attempt_id: String,
        terminal_observation_id: String,
        unmeasured_worker_id: String,
        unmeasured_attempt_id: String,
    },
    Membership(Box<MembershipSeed>),
    Grant(Box<GrantSeed>),
}

fn usage_quota() -> QuotaPolicyV1 {
    QuotaPolicyV1 {
        version: 1,
        max_active_workers: 5,
        max_cpu_millis: 7000,
        max_memory_bytes: 4_294_967_296,
        max_timeout_seconds: 7200,
    }
}

async fn seed_native_workers(fixture: &NativeFixture, mode: FixtureMode) -> Result<FixtureSeed> {
    use crate::audit::OwnedBrokerBindingStepV1;
    use crate::broker_registry::{
        BrokerAuthorityV1, BrokerGrantMutationV1, BrokerRuntimeKindV1,
        owned_execution::{
            OwnedBrokerExecutionOperationV1 as Operation, OwnedExecutionTargetV1 as Target,
        },
    };
    use crate::control::{
        MutationResultV1, RuntimeObservationV1, RuntimeStatusV1, WorkerMutationV1, WorkerStateV1,
        WorkerTransitionV1,
        session_control::{
            ProvisionSessionLaunchTargetV1, SessionLaunchPrepareRequestV1, SessionLaunchRequestV1,
            SessionLaunchTargetRecordV1,
        },
        session_execution::SessionExecutionTargetV1,
    };
    use crate::workload::{WorkloadBindingIssueV1, WorkloadSubjectV1};
    use sha2::{Digest, Sha256};

    let broker_id = uuid::Uuid::new_v4();
    let authority_id = uuid::Uuid::new_v4();
    let incarnation_id = uuid::Uuid::new_v4();
    let credential_id = uuid::Uuid::new_v4().to_string();
    let broker_bearer = format!("aigw1_{}", "99".repeat(32));
    let launch_count = if mode == FixtureMode::Usage { 2 } else { 1 };
    let mut launch_ops = Vec::with_capacity(launch_count);

    {
        let opened = fixture.open();
        let mut membership = opened
            .read("B", |store, access| {
                store.identity_memberships_scoped(access, fixture.principal())
            })?
            .into_iter()
            .find(|member| member.tenant_id == "B" && member.organization_scope == "synthetic-org")
            .context("synthetic B membership absent")?;
        let expected_revision = membership.revision;
        membership.revision += 1;
        membership.capabilities = [
            HumanCapabilityV1::LaunchSession,
            HumanCapabilityV1::ReadWorkerRegistry,
        ]
        .into_iter()
        .collect();
        opened.mutate_identity(
            "B",
            IdentityChangeV1::Membership {
                expected_revision,
                membership: membership.clone(),
            },
        );

        opened.write("B", |store, epoch, token| -> Result<()> {
            store.owned_broker_grant(
                epoch,
                token,
                &BrokerGrantMutationV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    broker_id: broker_id.to_string(),
                    expected_revision: None,
                    credential_id: credential_id.clone(),
                    incarnation_id: incarnation_id.to_string(),
                    authorities: vec![BrokerAuthorityV1 {
                        authority_id: authority_id.to_string(),
                        runtime_kind: BrokerRuntimeKindV1::Docker,
                    }],
                    lease_seconds: 120,
                    not_after: "2100-01-01T00:00:00.000Z".into(),
                },
            )?;
            store.owned_broker_binding_issue(
                epoch,
                token,
                OwnedBrokerBindingStepV1::Issue,
                &WorkloadBindingIssueV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    credential_id: credential_id.clone(),
                    expected_revision: 0,
                    subject: WorkloadSubjectV1::Broker {
                        broker_id: broker_id.to_string(),
                        incarnation_id: incarnation_id.to_string(),
                    },
                    sha256_digest: hex::encode(Sha256::digest(broker_bearer.as_bytes())),
                    expires_at: "2100-01-01T00:00:00.000Z".into(),
                },
            )?;
            Ok(())
        })?;

        let target_id = uuid::Uuid::new_v4();
        opened.write("B", |store, epoch, token| -> Result<()> {
            store.provision_session_launch_target_scoped(
                epoch,
                token,
                &ProvisionSessionLaunchTargetV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4(),
                    expected_revision: 0,
                    target: SessionLaunchTargetRecordV1 {
                        display_name: None,
                        version: 2,
                        launch_target_id: target_id,
                        revision: 1,
                        tenant_id: "B".into(),
                        organization_scope: "synthetic-org".into(),
                        active: true,
                        launchers: vec![fixture.principal().clone()],
                        execution: Some(SessionExecutionTargetV1 {
                            version: 1,
                            broker_id,
                            broker_profile_id: "browser-fixture".into(),
                            source_identity_hash: "d".repeat(64),
                            template: crate::api::owned_executions::fixture::fixture_template(),
                        }),
                    },
                },
            )?;
            Ok(())
        })?;

        let (scope, mut generation) = opened.read("B", |store, access| -> Result<_> {
            let revision = store.identity_authorization_revision_scoped(access)?;
            let generation = store.modern_discovery_generation(access)?;
            let scope = crate::identity::authorize_context(
                fixture.principal(),
                &membership,
                crate::identity::ContextModeV1::Personal,
                membership.revision,
            )
            .map_err(|failure| anyhow::anyhow!("browser fixture context refused: {failure:?}"))?
            .at_authorization_revision(revision);
            Ok((scope, generation))
        })?;
        let expires_at = (chrono::Utc::now() + chrono::Duration::hours(4))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        for _ in 0..launch_count {
            let prepare_op = uuid::Uuid::new_v4();
            let (preparation, next_gen) = opened.write("B", |store, epoch, token| {
                store.modern_session_launch_prepare(
                    epoch,
                    token,
                    &scope,
                    &SessionLaunchPrepareRequestV1 {
                        conversation: None,
                        version: 1,
                        operation_id: prepare_op,
                        launch_target_id: target_id,
                        expected_target_revision: 1,
                        expires_at: expires_at.clone(),
                    },
                    generation,
                )
            })?;
            if let Some(next_gen) = next_gen {
                generation = next_gen;
            }
            let (receipt, next_gen) = opened.write("B", |store, epoch, token| {
                store.modern_session_launch(
                    epoch,
                    token,
                    &scope,
                    &SessionLaunchRequestV1 {
                        version: 1,
                        operation_id: uuid::Uuid::new_v4(),
                        launch_target_id: target_id,
                        expected_target_revision: 1,
                        preparation_operation_id: prepare_op,
                        preparation_input_hash: preparation.input_hash,
                    },
                    generation,
                )
            })?;
            if let Some(next_gen) = next_gen {
                generation = next_gen;
            }
            launch_ops.push(receipt.operation_id);
        }
    }

    let seeded = {
        let bundle = fixture.owned_startup();
        bundle.activate_native_execution()?;
        let mut state = GatewayState::for_owned_human_sources(
            bundle,
            Policy::default(),
            None,
            Redactor::new(vec![]),
        )?;
        if mode == FixtureMode::Usage {
            state = state.with_worker_quotas(vec![("B".into(), usage_quota())])?;
        }
        let control = crate::api::control_transport::router(state.clone());
        let (res0, intent0) = crate::api::owned_executions::tests::reserve_launch_via_http(
            &control,
            &broker_bearer,
            launch_ops[0],
        )
        .await?;
        let result = if mode == FixtureMode::Workers {
            let worker = res0
                .admission
                .worker
                .context("workers fixture did not reserve a worker")?;
            FixtureSeed::Worker {
                worker_id: worker.worker_id,
                attempt_id: worker.attempt.attempt_id,
                session_id: worker.launch.session_id,
            }
        } else {
            let running = crate::api::owned_executions::tests::advance_to_running_via_http(
                &control,
                &broker_bearer,
                &res0,
                &intent0,
            )
            .await?;
            let worker_uuid = uuid::Uuid::parse_str(&running.worker_id)?;
            let trans_path = Target::worker(Operation::WorkerTransition, worker_uuid)
                .context("worker transition target")?
                .path();
            let (status, body) = crate::api::owned_executions::tests::exchange(
                &control,
                "POST",
                &trans_path,
                &broker_bearer,
                Some(serde_json::to_value(WorkerMutationV1 {
                    version: 1,
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    worker_id: running.worker_id.clone(),
                    attempt_id: running.attempt.attempt_id.clone(),
                    expected_revision: running.revision,
                    transition: WorkerTransitionV1::Observe {
                        observation: RuntimeObservationV1 {
                            inspection: running
                                .attempt
                                .created_inspection
                                .clone()
                                .context("running worker inspection absent")?,
                            observed_at: "2026-10-30T12:00:05Z".into(),
                            status: RuntimeStatusV1::Exited,
                            running: Some(false),
                            started_at: Some("2026-10-30T12:00:02.000000Z".into()),
                            finished_at: Some("2026-10-30T12:00:02.000250Z".into()),
                            exit_code: Some(0),
                            oom_killed: Some(false),
                            restart_count: Some(0),
                        },
                    },
                })?),
            )
            .await;
            ensure!(
                status == axum::http::StatusCode::OK,
                "usage fixture terminal observation failed ({status}): {body}"
            );
            let terminal: MutationResultV1 = serde_json::from_value(body)?;
            ensure!(
                terminal.worker.state == WorkerStateV1::Terminal && !terminal.worker.quota_held,
                "usage fixture did not record a terminal allocation"
            );
            let (res1, _) = crate::api::owned_executions::tests::reserve_launch_via_http(
                &control,
                &broker_bearer,
                launch_ops[1],
            )
            .await?;
            let unmeasured = res1
                .admission
                .worker
                .context("usage fixture unmeasured worker absent")?;
            ensure!(
                unmeasured.state == WorkerStateV1::Reserved && unmeasured.quota_held,
                "usage fixture unmeasured worker did not retain its quota"
            );
            FixtureSeed::Usage {
                worker_id: terminal.worker.worker_id,
                attempt_id: terminal.worker.attempt.attempt_id,
                terminal_observation_id: terminal.receipt.operation_id,
                unmeasured_worker_id: unmeasured.worker_id,
                unmeasured_attempt_id: unmeasured.attempt.attempt_id,
            }
        };
        if let Some(retirement) = state.human_retirement() {
            retirement.retire();
            retirement.drain().await?;
        }
        drop(control);
        drop(state);
        result
    };

    // Restore minimal ReadWorkerRegistry-only capability expected by browser_owned_snapshot.mjs.
    {
        let opened = fixture.open();
        let mut membership = opened
            .read("B", |store, access| {
                store.identity_memberships_scoped(access, fixture.principal())
            })?
            .into_iter()
            .find(|member| member.tenant_id == "B" && member.organization_scope == "synthetic-org")
            .context("synthetic B membership absent")?;
        let expected_revision = membership.revision;
        membership.revision += 1;
        membership.capabilities = [HumanCapabilityV1::ReadWorkerRegistry]
            .into_iter()
            .collect();
        opened.mutate_identity(
            "B",
            IdentityChangeV1::Membership {
                expected_revision,
                membership,
            },
        );
    }

    Ok(seeded)
}

struct MembershipSeed {
    member: MembershipV1,
    baseline: IdentityReceiptV1,
}

struct GrantSeed {
    member: MembershipV1,
    resource: ResourceRefV1,
    grant: ResourceGrantV1,
    baseline: IdentityReceiptV1,
}

fn seed_membership(
    opened: &NativeOpened,
    administrator: &PrincipalRefV1,
    organization_scope: String,
) -> Result<FixtureSeed> {
    let PrincipalRefV1::HumanLocal {
        installation_id, ..
    } = administrator
    else {
        bail!("browser membership administrator is not a local identity");
    };
    let principal = PrincipalRefV1::HumanLocal {
        installation_id: installation_id.clone(),
        account_id: uuid::Uuid::new_v4().to_string(),
    };
    opened.mutate_identity(
        "B",
        IdentityChangeV1::Account {
            expected_revision: 0,
            account: HumanAccountV1 {
                version: 1,
                principal: principal.clone(),
                display_name: MEMBER_DISPLAY_NAME.into(),
                revision: 1,
                active: true,
            },
        },
    );
    let member = MembershipV1 {
        version: 1,
        membership_id: uuid::Uuid::new_v4().to_string(),
        principal,
        tenant_id: "B".into(),
        organization_scope,
        revision: 1,
        active: true,
        capabilities: [
            HumanCapabilityV1::ReadMetadata,
            HumanCapabilityV1::ReadContent,
        ]
        .into_iter()
        .collect(),
    };
    let baseline = opened.mutate_identity(
        "B",
        IdentityChangeV1::Membership {
            expected_revision: 0,
            membership: member.clone(),
        },
    );
    Ok(FixtureSeed::Membership(Box::new(MembershipSeed {
        member,
        baseline,
    })))
}

fn seed_grant(opened: &NativeOpened, administrator: &PrincipalRefV1) -> Result<FixtureSeed> {
    use std::collections::BTreeSet;

    let FixtureSeed::Membership(member_seed) =
        seed_membership(opened, administrator, "synthetic-org".into())?
    else {
        bail!("grant fixture did not produce its synthetic member");
    };
    let resource = ResourceRefV1 {
        kind: ResourceKindV1::Session,
        resource_id: RESOURCE.into(),
    };
    let mut event = Event::new("fixture.owned-browser-grant");
    event.session_id = Some(RESOURCE.into());
    event.data = json!({"private_content": PRIVATE_CONTENT});
    opened.seed_events("B", vec![event]);
    let grant = ResourceGrantV1 {
        version: 1,
        tenant_id: "B".into(),
        organization_scope: "synthetic-org".into(),
        resource: resource.clone(),
        owner: administrator.clone(),
        revision: 1,
        active: true,
        shares: vec![ResourceShareV1 {
            principal: member_seed.member.principal.clone(),
            permissions: [ResourcePermissionV1::Metadata]
                .into_iter()
                .collect::<BTreeSet<_>>(),
        }],
    };
    let baseline = opened.mutate_identity(
        "B",
        IdentityChangeV1::ResourceGrant {
            expected_revision: 0,
            grant: grant.clone(),
        },
    );
    Ok(FixtureSeed::Grant(Box::new(GrantSeed {
        member: member_seed.member,
        resource,
        grant,
        baseline,
    })))
}

async fn seed(mode: FixtureMode) -> Result<(NativeFixture, FixtureSeed)> {
    let fixture = NativeFixture::new_owned_local();
    if matches!(mode, FixtureMode::Workers | FixtureMode::Usage) {
        let seeded = seed_native_workers(&fixture, mode).await?;
        return Ok((fixture, seeded));
    }
    let seeded = {
        let opened = fixture.open();
        let mut membership = opened
            .read("B", |store, access| {
                store.identity_memberships_scoped(access, fixture.principal())
            })?
            .into_iter()
            .find(|member| member.tenant_id == "B" && member.organization_scope == "synthetic-org")
            .context("synthetic B membership absent")?;
        let organization_scope = membership.organization_scope.clone();
        let expected_revision = membership.revision;
        membership.revision = membership
            .revision
            .checked_add(1)
            .context("synthetic membership revision overflow")?;
        match mode {
            FixtureMode::Membership => {
                membership.capabilities = [
                    HumanCapabilityV1::ManageMemberships,
                    HumanCapabilityV1::ReadMemberships,
                ]
                .into_iter()
                .collect();
            }
            FixtureMode::Grant => {
                membership.capabilities = [
                    HumanCapabilityV1::ReadMetadata,
                    HumanCapabilityV1::ReadContent,
                    HumanCapabilityV1::ReadMemberships,
                    HumanCapabilityV1::ManageGrants,
                ]
                .into_iter()
                .collect();
            }
            FixtureMode::Journal | FixtureMode::ReadBudget429 => {
                // The Journal tests profile refusal even when the owner holds the right.
                membership.capabilities.insert(HumanCapabilityV1::Export);
            }
            FixtureMode::Workers | FixtureMode::Usage => unreachable!(),
        }
        opened.mutate_identity(
            "B",
            IdentityChangeV1::Membership {
                expected_revision,
                membership,
            },
        );
        match mode {
            FixtureMode::Membership => {
                seed_membership(&opened, fixture.principal(), organization_scope)?
            }
            FixtureMode::Grant => seed_grant(&opened, fixture.principal())?,
            FixtureMode::Journal | FixtureMode::ReadBudget429 => {
                let events = [1, 2]
                    .into_iter()
                    .map(|ordinal| {
                        let mut event = Event::new("fixture.owned-browser");
                        event.session_id = Some(RESOURCE.into());
                        event.data =
                            json!({"private_content": PRIVATE_CONTENT, "ordinal": ordinal});
                        event
                    })
                    .collect();
                let ids = opened
                    .seed_events("B", events)
                    .into_iter()
                    .map(|stored| stored.event.id)
                    .collect();
                opened.mutate_identity(
                    "B",
                    IdentityChangeV1::ResourceGrant {
                        expected_revision: 0,
                        grant: ResourceGrantV1 {
                            version: 1,
                            tenant_id: "B".into(),
                            organization_scope: "synthetic-org".into(),
                            resource: ResourceRefV1 {
                                kind: ResourceKindV1::Session,
                                resource_id: RESOURCE.into(),
                            },
                            owner: fixture.principal().clone(),
                            revision: 1,
                            active: true,
                            shares: Vec::new(),
                        },
                    },
                );
                FixtureSeed::Journal(ids)
            }
            FixtureMode::Workers | FixtureMode::Usage => unreachable!(),
        }
    };
    Ok((fixture, seeded))
}

async fn control(
    config: &Config,
    database: &Path,
    deadline: Instant,
    servers: &Servers,
    lock: &mut OwnSqliteLock,
) -> Result<u16> {
    let mut accepted = Vec::<PrivateFile>::new();
    let mut sequence = 1;
    loop {
        ensure!(
            Instant::now() < deadline,
            "fixture control deadline exceeded"
        );
        ensure!(
            !servers.tasks.iter().any(JoinHandle::is_finished),
            "fixture HTTP server stopped unexpectedly"
        );
        for file in &accepted {
            file.revalidate()?;
        }
        let name = format!("{sequence:04}.json");
        let Some(file) = config
            .commands
            .persistent_read(&name, COMMAND_BYTES as u64, &[])?
        else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let command = decode(file.bytes(), sequence)?;
        file.revalidate()?;
        let (status, code) = match command.action {
            Action::LockOwnSqlite => lock.acquire(database)?,
            Action::UnlockOwnSqlite => {
                if lock.release()? {
                    (AckStatus::Unlocked, None)
                } else {
                    (AckStatus::Rejected, Some("not_locked"))
                }
            }
            Action::Stop => {
                lock.release()?;
                (AckStatus::Stopping, None)
            }
        };
        file.revalidate()?;
        publish(
            &config.acknowledgements,
            &name,
            &Ack {
                version: 1,
                sequence,
                action: command.action,
                command_sha256: file.digest(),
                status,
                own_sqlite_locked: lock.0.is_some(),
                code,
            },
        )?;
        accepted.push(file);
        if matches!(command.action, Action::Stop) {
            return Ok(sequence);
        }
        ensure!(
            sequence < COMMAND_LIMIT,
            "fixture command limit reached without stop"
        );
        sequence += 1;
    }
}

#[derive(Serialize)]
struct Receipt {
    audit_event_id: String,
    request_id: String,
    action: String,
    received_at: String,
}

fn open_receipt_database(path: &Path) -> Result<rusqlite::Connection> {
    let connection = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    connection.busy_timeout(Duration::ZERO)?;
    Ok(connection)
}

#[derive(Serialize)]
struct MembershipChangeProof {
    mutation_count: u8,
    receipt: Option<HumanMembershipChangeReceiptV1>,
}

fn membership_change_proof(
    path: &Path,
    seed: &MembershipSeed,
    administrator: &PrincipalRefV1,
) -> Result<MembershipChangeProof> {
    let connection = open_receipt_database(path)?;
    let mut statement = connection.prepare(
        "SELECT seq,payload FROM events WHERE kind='control.identity.mutation' AND seq>?1
         ORDER BY seq LIMIT 2",
    )?;
    let mut rows = statement.query([seed.baseline.audit_seq])?;
    let Some(row) = rows.next()? else {
        return Ok(MembershipChangeProof {
            mutation_count: 0,
            receipt: None,
        });
    };
    let audit_seq: i64 = row.get(0)?;
    let payload: String = row.get(1)?;
    ensure!(
        rows.next()?.is_none(),
        "more than one identity mutation after seed"
    );
    ensure!(
        payload.len() <= OUTPUT_BYTES,
        "membership audit exceeds its bound"
    );
    let event: Event = serde_json::from_str(&payload)?;
    let record = IdentityAuditRecord::decode_replay(&event.data)?;
    let mut expected = seed.member.clone();
    expected.revision = 2;
    expected
        .capabilities
        .remove(&HumanCapabilityV1::ReadContent);
    ensure!(
        record.mutation.actor == *administrator
            && record.mutation.change
                == (IdentityChangeV1::Membership {
                    expected_revision: 1,
                    membership: expected.clone(),
                })
            && seed.baseline.authorization_revision.checked_add(1)
                == Some(record.authorization_revision),
        "membership audit differs from the single delegated change"
    );
    let indexed: (i64, String) = connection.query_row(
        "SELECT event_seq,input_hash FROM identity_operations WHERE operation_id=?1",
        [&record.mutation.operation_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let (projected_seq, member_json): (i64, String) = connection.query_row(
        "SELECT event_seq,payload_json FROM identity_memberships WHERE membership_id=?1",
        [&expected.membership_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    ensure!(
        indexed == (audit_seq, record.input_hash)
            && projected_seq == audit_seq
            && serde_json::from_str::<MembershipV1>(&member_json)? == expected,
        "membership operation index or projection differs from the audit"
    );
    Ok(MembershipChangeProof {
        mutation_count: 1,
        receipt: Some(HumanMembershipChangeReceiptV1 {
            version: 1,
            operation_id: record.mutation.operation_id,
            membership_id: expected.membership_id,
            membership_revision: expected.revision.to_string(),
            authorization_revision: record.authorization_revision.to_string(),
            audit_seq: audit_seq.to_string(),
        }),
    })
}

#[derive(Serialize)]
struct GrantChangeProof {
    mutation_count: u8,
    receipt: Option<HumanGrantChangeReceiptV1>,
}

fn grant_change_proof(
    path: &Path,
    seed: &GrantSeed,
    administrator: &PrincipalRefV1,
) -> Result<GrantChangeProof> {
    use std::collections::BTreeSet;

    let connection = open_receipt_database(path)?;
    let mut statement = connection.prepare(
        "SELECT seq,payload FROM events WHERE kind='control.identity.mutation' AND seq>?1
         ORDER BY seq LIMIT 2",
    )?;
    let mut rows = statement.query([seed.baseline.audit_seq])?;
    let Some(row) = rows.next()? else {
        return Ok(GrantChangeProof {
            mutation_count: 0,
            receipt: None,
        });
    };
    let audit_seq: i64 = row.get(0)?;
    let payload: String = row.get(1)?;
    ensure!(
        rows.next()?.is_none(),
        "more than one identity mutation after grant seed"
    );
    ensure!(
        payload.len() <= OUTPUT_BYTES,
        "grant audit exceeds its bound"
    );
    let event: Event = serde_json::from_str(&payload)?;
    let record = IdentityAuditRecord::decode_replay(&event.data)?;
    let mut expected = seed.grant.clone();
    expected.revision = 2;
    expected.shares = vec![ResourceShareV1 {
        principal: seed.member.principal.clone(),
        permissions: [
            ResourcePermissionV1::Metadata,
            ResourcePermissionV1::Content,
        ]
        .into_iter()
        .collect::<BTreeSet<_>>(),
    }];
    ensure!(
        record.mutation.actor == *administrator
            && record.mutation.change
                == (IdentityChangeV1::ResourceGrant {
                    expected_revision: 1,
                    grant: expected.clone(),
                })
            && seed.baseline.authorization_revision.checked_add(1)
                == Some(record.authorization_revision),
        "grant audit differs from the single delegated change"
    );
    let indexed: (i64, String) = connection.query_row(
        "SELECT event_seq,input_hash FROM identity_operations WHERE operation_id=?1",
        [&record.mutation.operation_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let resource_key = seed.resource.key()?;
    let (projected_seq, grant_json): (i64, String) = connection.query_row(
        "SELECT event_seq,payload_json FROM identity_resources WHERE resource_key=?1",
        [&resource_key],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    ensure!(
        indexed == (audit_seq, record.input_hash)
            && projected_seq == audit_seq
            && serde_json::from_str::<ResourceGrantV1>(&grant_json)? == expected,
        "grant operation index or projection differs from the audit"
    );
    Ok(GrantChangeProof {
        mutation_count: 1,
        receipt: Some(HumanGrantChangeReceiptV1 {
            version: 1,
            operation_id: record.mutation.operation_id,
            resource: seed.resource.clone(),
            grant_revision: expected.revision.to_string(),
            authorization_revision: record.authorization_revision.to_string(),
            audit_seq: audit_seq.to_string(),
        }),
    })
}

fn export_receipts(root: &Directory, path: &Path, tenant: &str) -> Result<()> {
    let connection = open_receipt_database(path)?;
    // Worker registry receipts carry their own event kind instead of data.action.
    let mut statement = connection.prepare(
        "SELECT id,json_extract(payload,'$.data.request_id'),
                CASE kind WHEN ?1 THEN kind
                ELSE json_extract(payload,'$.data.action') END,received_at
         FROM events WHERE kind IN ('control.identity.access',?1)
         ORDER BY seq LIMIT 1001",
    )?;
    let rows = statement.query_map([WORKER_RECEIPT_KIND], |row| {
        Ok(Receipt {
            audit_event_id: row.get(0)?,
            request_id: row.get(1)?,
            action: row.get(2)?,
            received_at: row.get(3)?,
        })
    })?;
    let mut receipts = Vec::new();
    for row in rows {
        let row = row?;
        ensure!(
            row.audit_event_id.len() <= 64
                && row.request_id.len() <= 64
                && row.received_at.len() <= 64
                && [
                    "identity",
                    "resources",
                    "events",
                    "event",
                    "stream",
                    "summary",
                    "quota",
                    "usage",
                    "memberships",
                    "grants",
                    WORKER_RECEIPT_KIND
                ]
                .contains(&row.action.as_str()),
            "invalid bounded access receipt"
        );
        receipts.push(row);
    }
    let complete = receipts.len() <= RECEIPT_LIMIT;
    receipts.truncate(RECEIPT_LIMIT);
    publish(
        root,
        "RECEIPTS.json",
        &json!({"version":1,"tenant_id":tenant,"complete":complete,"limit":RECEIPT_LIMIT,"records":receipts}),
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit owned browser QA only; requires private control root and admitted frontend dist"]
async fn serve_owned_browser_fixture() -> Result<()> {
    let started = Instant::now();
    let (mode, opt_in) = match std::env::var(ENABLE).as_deref() {
        Ok("run-v1") => (FixtureMode::Journal, "run-v1"),
        Ok(READ_BUDGET_429_MODE) => (FixtureMode::ReadBudget429, READ_BUDGET_429_MODE),
        Ok(WORKER_MODE) => (FixtureMode::Workers, WORKER_MODE),
        Ok(USAGE_MODE) => (FixtureMode::Usage, USAGE_MODE),
        Ok(MEMBERSHIP_MODE) => (FixtureMode::Membership, MEMBERSHIP_MODE),
        Ok(GRANT_MODE) => (FixtureMode::Grant, GRANT_MODE),
        _ => bail!("owned browser fixture requires its explicit opt-in"),
    };
    let config = Config::load(opt_in)?;
    let deadline = started + Duration::from_secs(config.seconds) - CLOSE_RESERVE;
    let (fixture, seeded) = seed(mode).await?;
    let bundle = if mode == FixtureMode::ReadBudget429 {
        let mut request = fixture.owned_request();
        for options in request.sources.values_mut() {
            if let crate::human_authority::startup::HumanOwnedSourceOptions::TenantStore {
                capacity,
                ..
            } = options
            {
                capacity.human_tenant.events = 4;
                capacity.human_principal.events = 2;
            }
        }
        crate::human_authority::startup::HumanOwnedStartupBundle::open_native_sqlite(request)?
    } else {
        fixture.owned_startup()
    };
    let mut state = GatewayState::for_owned_human_sources(
        bundle,
        Policy::default(),
        None,
        Redactor::new(vec![]),
    )?;
    if mode == FixtureMode::Usage {
        state = state.with_worker_quotas(vec![("B".into(), usage_quota())])?;
    }
    let source = state
        .owned_human
        .as_ref()
        .context("owned source absent")?
        .sources[1]
        .descriptor();
    if !matches!(mode, FixtureMode::Journal | FixtureMode::ReadBudget429) {
        ensure!(
            source.tenant_id.as_deref() == Some("B") && source.required_format == 15,
            "administration fixture requires the retained tenant B Store15"
        );
    }
    let database = source.storage_binding.path();
    let mut servers = Servers::new(&state)?;
    let mut lock = OwnSqliteLock::default();
    let work = async {
        ensure!(Instant::now() < deadline, "fixture setup exhausted its budget");
        let gateway = servers.bind(gateway_router(state.clone())).await?;
        let dashboard = dashboard_router_with_human_mode(&format!("http://{gateway}"), None, config.dist.clone(), None, true)?;
        let dashboard = servers.bind(dashboard).await?;
        publish_bytes(&config.root, "BEARER.txt", NativeFixture::bearer("B").as_bytes())?;
        let mut ready = json!({
            "version":1,"dashboard_url":format!("http://{dashboard}"),"bearer_b":NativeFixture::bearer("B"),
            "tenant_id":"B",
            "budget_seconds":config.seconds,"commands":"commands","acks":"acks","command_limit":COMMAND_LIMIT
        });
        match &seeded {
            FixtureSeed::Journal(event_ids) => {
                if mode == FixtureMode::ReadBudget429 {
                    ready["mode"] = json!("read_budget_429");
                }
                ready["resource"] = json!({"kind":"session","resource_id":RESOURCE});
                ready["event_ids"] = json!(event_ids);
            }
            FixtureSeed::Worker {
                worker_id,
                attempt_id,
                session_id,
            } => {
                ready["mode"] = json!("worker_registry");
                ready["worker"] = json!({
                    "worker_id": worker_id,
                    "attempt_id": attempt_id,
                    "session_id": session_id,
                });
            }
            FixtureSeed::Usage {
                worker_id,
                attempt_id,
                terminal_observation_id,
                unmeasured_worker_id,
                unmeasured_attempt_id,
            } => {
                ready["mode"] = json!("usage");
                ready["usage"] = json!({
                    "allocated": {
                        "worker_id": worker_id,
                        "attempt_id": attempt_id,
                        "terminal_observation_id": terminal_observation_id,
                    },
                    "unmeasured": {
                        "worker_id": unmeasured_worker_id,
                        "attempt_id": unmeasured_attempt_id,
                    },
                });
            }
            FixtureSeed::Membership(seed) => {
                ready["mode"] = json!("membership");
                ready["membership"] = json!({
                    "membership_id": seed.member.membership_id,
                    "display_name": MEMBER_DISPLAY_NAME,
                    "revision": seed.member.revision.to_string(),
                });
            }
            FixtureSeed::Grant(seed) => {
                ready["mode"] = json!("grant");
                ready["grant"] = json!({
                    "resource": seed.resource,
                    "revision": seed.grant.revision.to_string(),
                    "member_display_name": MEMBER_DISPLAY_NAME,
                    "member_principal": seed.member.principal,
                });
            }
        }
        publish(&config.root, "READY.json", &ready)?;
        eprintln!("OWNED_BROWSER_READY {}", config.root.path().join("READY.json").display());
        control(&config, &database, deadline, &servers, &mut lock).await
    }.await;
    // All normal errors, protocol errors and deadline expiry take this same
    // cleanup path. Unlock before waiting for actual HTTP/blocking usages.
    let unlocked = lock.release().is_ok();
    let stopped = servers.close().await;
    let receipts = export_receipts(&config.root, &database, "B");
    let membership_change = match &seeded {
        FixtureSeed::Membership(seed) if stopped.is_ok() => {
            membership_change_proof(&database, seed, fixture.principal()).map(Some)
        }
        _ => Ok(None),
    };
    let grant_change = match &seeded {
        FixtureSeed::Grant(seed) if stopped.is_ok() => {
            grant_change_proof(&database, seed, fixture.principal()).map(Some)
        }
        _ => Ok(None),
    };
    let receipts_exported = receipts.is_ok() && membership_change.is_ok() && grant_change.is_ok();
    let mut closed = json!({
        "version":1,"completed":work.is_ok() && unlocked && stopped.is_ok() && receipts_exported,
        "commands_processed":work.as_ref().ok().copied(),"sqlite_lock_released":unlocked,
        "servers_and_owner_drained":stopped.is_ok(),"receipts_exported":receipts_exported,
        "stop_reason":if work.is_ok() {"requested"} else {"error_or_deadline"}
    });
    if mode == FixtureMode::Membership {
        closed["membership_change"] =
            json!(membership_change.as_ref().ok().and_then(Option::as_ref));
    }
    if mode == FixtureMode::Grant {
        closed["grant_change"] = json!(grant_change.as_ref().ok().and_then(Option::as_ref));
    }
    publish(&config.root, "CLOSED.json", &closed)?;
    eprintln!(
        "OWNED_BROWSER_CLOSED {}",
        config.root.path().join("CLOSED.json").display()
    );
    ensure!(unlocked, "fixture SQLite lock cleanup failed");
    work?;
    stopped?;
    receipts?;
    let _ = membership_change?;
    let _ = grant_change?;
    Ok(())
}

#[test]
fn closed_browser_commands_refuse_unknown_inputs_and_sequence_changes() {
    assert!(
        decode(
            br#"{"version":1,"sequence":1,"action":"lock_own_sqlite"}"#,
            1
        )
        .is_ok()
    );
    for bytes in [
        br#"{"version":1,"sequence":2,"action":"stop"}"#.as_slice(),
        br#"{"version":2,"sequence":1,"action":"stop"}"#.as_slice(),
        br#"{"version":1,"sequence":1,"action":"sql"}"#.as_slice(),
        br#"{"version":1,"sequence":1,"action":"stop","path":"/elsewhere"}"#.as_slice(),
        br#"{"version":1,"sequence":1,"action":"stop","tenant":"A"}"#.as_slice(),
    ] {
        assert!(decode(bytes, 1).is_err());
    }
    assert!(decode(&vec![b' '; COMMAND_BYTES + 1], 1).is_err());
    assert!(decode(br#"{"version":1,"sequence":33,"action":"stop"}"#, 33).is_err());
    let error = decode(
        br#"{"version":1,"sequence":1,"action":"synthetic-value-must-not-be-echoed"}"#,
        1,
    )
    .err()
    .unwrap();
    assert!(!format!("{error:#}").contains("synthetic-value-must-not-be-echoed"));
}
