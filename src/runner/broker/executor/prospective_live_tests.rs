//! Real writer/Gateway/SQLite/native IPC boundary tests. Created snapshots are
//! explicit synthetic DATA and the native fixture supplies SyntheticReady;
//! no ManagedRuntime, engine effect or provider is invoked or qualified.
use super::*;
use crate::runner::AuditClient;
use crate::{
    api::{GatewayState, TenantGateway, gateway_router},
    broker::{
        clock::NativeHostClock,
        enforcer::{EnforcerClient, retirement::test_support::ProspectiveFixture},
        journal::retirement_live_fixture::{
            INVOCATION_DATA_PROGRAM, LiveFixture, live_fixture_with_created_helper_for_prospective,
            live_fixture_with_gateway, live_fixture_with_pending_arm_for_prospective,
        },
    },
    control_fs::Directory,
    redaction::Redactor,
    runtime::{Runtime, RuntimeKind},
};
use std::{path::Path, sync::atomic::AtomicUsize};
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};

const RUNNER: &str = "runner-prospective-boundary-aaaaaaaaaaaaaaaaaaaaaaaa";
const VIEWER: &str = "viewer-prospective-boundary-bbbbbbbbbbbbbbbbbbbbbbbb";

struct BoundaryFixture {
    roots: Option<(tempfile::TempDir, tempfile::TempDir)>,
    store: Arc<crate::audit::Store>,
    journal: crate::broker::journal::Journal,
    intent: crate::broker::intent::ExecutionIntentV1,
    registration: RegistrationV1,
}
impl From<LiveFixture> for BoundaryFixture {
    fn from(value: LiveFixture) -> Self {
        Self {
            roots: Some((value._root, value._store_root)),
            store: Arc::new(value.store),
            journal: value.journal,
            intent: value.intent,
            registration: value.registration,
        }
    }
}
impl Drop for BoundaryFixture {
    fn drop(&mut self) {
        // Writer Drop is deliberately nonblocking. Preserve these private
        // roots rather than deleting a namespace before its native return is
        // independently observed; the test does not invent a writer join.
        if let Some((journal, store)) = self.roots.take() {
            let _journal = journal.keep();
            let _store = store.keep();
        }
    }
}

#[derive(Default)]
struct Posts {
    total: AtomicUsize,
    arm: AtomicUsize,
    claim: AtomicUsize,
    cleanup: AtomicUsize,
    reject_next_claim_429: std::sync::atomic::AtomicBool,
    drop_next_claim_response: std::sync::atomic::AtomicBool,
}
struct Gateway {
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}
impl Gateway {
    async fn start(
        listener: TcpListener,
        fixture: &BoundaryFixture,
        posts: Arc<Posts>,
    ) -> Result<Self> {
        // The same real database is retained; no response DTO or fake receipt
        // is substituted for the authenticated HTTP endpoint.
        let state = GatewayState::for_tenants(
            vec![TenantGateway {
                tenant_id: fixture.journal.scope().tenant_id().into(),
                store: Arc::clone(&fixture.store),
                runner_token: RUNNER.into(),
                viewer_token: VIEWER.into(),
            }],
            crate::policy::Policy::default(),
            None,
            Redactor::new(vec![]),
        )?;
        let cleanup_path = format!(
            "/control/api/v1/workers/{}/helper-cleanup",
            fixture.registration.arm().worker_id
        );
        let app = gateway_router(state).layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let posts = Arc::clone(&posts);
                let is_cleanup = request.uri().path() == cleanup_path.as_str();
                async move {
                    let is_claim = request.method() == axum::http::Method::POST
                        && (request.uri().path().ends_with("/armed-start-claims")
                            || request.uri().path().ends_with("/helper-start-claims"));
                    if request.method() == axum::http::Method::POST {
                        posts.total.fetch_add(1, Ordering::SeqCst);
                        if is_cleanup {
                            posts.cleanup.fetch_add(1, Ordering::SeqCst);
                        }
                        if request.uri().path().ends_with("/arms") {
                            posts.arm.fetch_add(1, Ordering::SeqCst);
                        }
                        if is_claim {
                            posts.claim.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if is_claim && posts.reject_next_claim_429.swap(false, Ordering::SeqCst) {
                        return axum::response::Response::builder()
                            .status(axum::http::StatusCode::TOO_MANY_REQUESTS)
                            .body(axum::body::Body::from("rate limited"))
                            .unwrap();
                    }
                    let response = next.run(request).await;
                    if is_claim
                        && response.status().is_success()
                        && posts.drop_next_claim_response.swap(false, Ordering::SeqCst)
                    {
                        let (mut parts, _) = response.into_parts();
                        parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                        let body = axum::body::Body::from_stream(futures_util::stream::once(
                            std::future::ready(Err::<axum::body::Bytes, std::io::Error>(
                                std::io::Error::new(
                                    std::io::ErrorKind::ConnectionReset,
                                    "test fixture drops the committed claim acknowledgement",
                                ),
                            )),
                        ));
                        return axum::response::Response::from_parts(parts, body);
                    }
                    response
                }
            },
        ));
        let (stop, receive) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = receive.await;
                })
                .await
        });
        Ok(Self { stop, task })
    }
    async fn finish(self) -> Result<()> {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(15), self.task).await???;
        Ok(())
    }
}

async fn context(fixture: &BoundaryFixture, origin: &str) -> Result<AuthenticatedBatchContext> {
    let runtime = Runtime::with_program(RuntimeKind::Docker, Path::new(INVOCATION_DATA_PROGRAM))?;
    AuthenticatedBatchContext::for_executor_test(
        AuditClient::new(origin, RUNNER)?,
        fixture.journal.scope().clone(),
        Directory::open_existing(&fixture.intent.initial_options().run_options().config_dir)?,
        runtime,
    )
    .await
}

#[derive(Clone, Copy)]
enum Refusal {
    Capacity,
    Cancelled,
    WriterUnknown,
}

async fn refused_before_arm(scenario: Refusal) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_created_helper_for_prospective(&origin));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let context = context(&fixture, &origin).await?;
    let mut native = ProspectiveFixture::start(fixture.journal.scope().installation_id(), 1).await;
    let full = native.client().await;
    if matches!(scenario, Refusal::Capacity) {
        let target = fixture.registration.prospective()?;
        native.install(&target);
        full.reserve_prospective(target, context.cancel_generation().clone(), false)
            .await?;
    }
    let enforcer = ExecutionEnforcerV1::Full3(full);
    let result = async {
        let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
        let executor =
            BatchExecutor::new(writer.clone(), enforcer, Arc::new(NativeHostClock::new()?));
        let execution = Execution::open(&executor, fixture.intent.operation_id(), &context).await?;
        let (before, draft) = execution.load().await?;
        ensure!(
            !draft
                .operations
                .iter()
                .any(|op| matches!(op, Operation::Arm { .. })),
            "Created fixture already has an Arm"
        );
        let helper = draft
            .helpers
            .iter()
            .find(|helper| helper.owned().is_some())
            .context("Created helper missing")?;
        if matches!(scenario, Refusal::Cancelled) {
            context.cancel_generation().invalidate();
        }
        let target = fixture.registration.prospective()?;
        let mut barrier = if matches!(scenario, Refusal::WriterUnknown) {
            Some(writer.advance_reply_barrier_for_test(true).await?)
        } else { None };
        let attempt = execution.arm_and_claim_bound(
                target.authority(),
                helper.owned().unwrap().clone(),
                Some((helper.policy(), helper.permission())),
            );
        tokio::pin!(attempt);
        if let Some(held) = barrier.as_mut() {
            tokio::select! {
                _ = &mut attempt => return Err(anyhow!("writer failed before reaching its real publication barrier")),
                entered = tokio::time::timeout(Duration::from_secs(30), held.entered()) => {
                    entered.context("writer publication barrier was not reached")?;
                },
            }
        }
        drop(barrier);
        let outcome = attempt.await;
        let _error = outcome
            .err()
            .context("unprotected fresh Arm was accepted")?;
        ensure!(
            posts.arm.load(Ordering::SeqCst) == 0 && posts.claim.load(Ordering::SeqCst) == 0,
            "refusal occurred after HTTP Arm/claim"
        );
        let strict = execution.load().await;
        if matches!(scenario, Refusal::Capacity | Refusal::WriterUnknown) {
            if matches!(scenario, Refusal::WriterUnknown) {
                ensure!(executor.enforcer.full3().unwrap().require_new_prearm_identity().is_err(),
                    "unknown pending publication left new identities enabled");
                ensure!(executor.enforcer.status().await?.slot_count() == 0,
                    "native owner was allocated before the failed pending publication");
            }
            let known = match strict {
                Ok((head, draft)) => {
                    let pending: Vec<_> = draft.operations.iter().filter_map(|op| match op {
                        Operation::Arm {request,response:None,..} => Some(request), _=>None,
                    }).collect();
                    ensure!(pending.len() == 1, "refusal lost or duplicated the exact pending Arm");
                    Some((head.head().clone(), pending[0].operation_id.clone(), pending[0].deadline_ns_decimal.clone()))
                }
                Err(_) if matches!(scenario, Refusal::WriterUnknown) => None,
                Err(error) => return Err(error),
            };
            let retry = execution.arm_and_claim_bound(target.authority(), helper.owned().unwrap().clone(),
                Some((helper.policy(), helper.permission()))).await;
            ensure!(retry.is_err(), "unowned pending retry acquired a new permission");
            ensure!(posts.arm.load(Ordering::SeqCst) == 0 && posts.claim.load(Ordering::SeqCst) == 0,
                "unowned/unknown pending retry issued an Arm or claim RPC");
            match (known, execution.load().await) {
                (Some((head, arm_id, deadline)), Ok((after, draft))) => {
                    let pending: Vec<_> = draft.operations.iter().filter_map(|op| match op {
                        Operation::Arm {request,..} => Some(request), _=>None,
                    }).collect();
                    let head_changed = after.head() != &head;
                    let count = pending.len();
                    let id_same = pending.first().is_some_and(|arm| arm.operation_id == arm_id);
                    let deadline_same = pending.first().is_some_and(|arm| arm.deadline_ns_decimal == deadline);
                    ensure!(!head_changed && count == 1 && id_same && deadline_same,
                        "refused retry changed pending identity, deadline or durable head: head_changed={head_changed} count={count} id_same={id_same} deadline_same={deadline_same} revision_before={} revision_after={}",
                        head.revision(), after.head().revision());
                }
                (None, Err(_)) => {}, // Strict publication remains UNKNOWN.
                _ => return Err(anyhow!("unknown pending publication was silently reclassified")),
            }
        } else {
            let (after, draft) = strict?;
            ensure!(before.head() == after.head(), "pre-ACK refusal changed the durable head");
            ensure!(!draft.operations.iter().any(|op| matches!(op, Operation::Arm {..})), "refusal persisted a new Arm");
        }
        Ok(())
    }
    .await;
    native.finish().await;
    gateway.finish().await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn installed_prospective_capacity_refuses_before_arm_rpc() {
    Box::pin(refused_before_arm(Refusal::Capacity))
        .await
        .unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_generation_refuses_before_arm_rpc() {
    Box::pin(refused_before_arm(Refusal::Cancelled))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_pending_writer_ack_never_generates_another_arm_or_rpc() {
    Box::pin(refused_before_arm(Refusal::WriterUnknown))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_arm_ack_replays_same_owner_and_deadline_without_claim() {
    let result = Box::pin(lost_ack()).await;
    result.unwrap();
}
async fn lost_ack() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_pending_arm_for_prospective(&origin));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let context = context(&fixture, &origin).await?;
    let target = fixture.registration.prospective()?;
    let mut native = ProspectiveFixture::start(fixture.journal.scope().installation_id(), 1).await;
    native.install(&target);
    let full = native.client().await;
    full.reserve_prospective(target.clone(), context.cancel_generation().clone(), false)
        .await?;
    let _issued = full
        .begin_prospective_arm_exchange(&target, context.cancel_generation())
        .await?;
    let result = async {
        let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
        let executor = BatchExecutor::new(
            writer.clone(),
            ExecutionEnforcerV1::Full3(full.clone()),
            Arc::new(NativeHostClock::new()?),
        );
        let execution = Execution::open(&executor, fixture.intent.operation_id(), &context).await?;
        let (_, draft) = execution.load().await?;
        let helper = draft
            .helpers
            .iter()
            .find(|helper| helper.owned().is_some())
            .context("pending helper missing")?;
        ensure!(
            draft
                .operations
                .iter()
                .any(|op| matches!(op, Operation::Arm { response: None, .. })),
            "lost ACK pending missing"
        );
        let before = serde_json::to_vec(&fixture.store.worker(&target.arm().worker_id)?)?;
        let outcome = execution
            .arm_and_claim_bound(
                target.authority(),
                helper.owned().unwrap().clone(),
                Some((helper.policy(), helper.permission())),
            )
            .await?;
        ensure!(
            matches!(outcome, PrearmedStartDirective::ObserveOnly),
            "pending Arm replay created a fresh permission"
        );
        ensure!(
            posts.arm.load(Ordering::SeqCst) == 1 && posts.claim.load(Ordering::SeqCst) == 0,
            "lost ACK replay emitted an extra claim or Arm"
        );
        ensure!(
            before == serde_json::to_vec(&fixture.store.worker(&target.arm().worker_id)?)?,
            "idempotent Arm replay changed worker state"
        );
        let (_, draft) = execution.load().await?;
        let arms: Vec<_> = draft
            .operations
            .iter()
            .filter_map(|op| match op {
                Operation::Arm {
                    request,
                    response: Some(response),
                    ..
                } => Some((request, response)),
                _ => None,
            })
            .collect();
        ensure!(
            arms.len() == 1
                && arms[0].0.operation_id == target.arm_id()
                && arms[0].0.deadline_ns_decimal == target.arm().deadline_ns_decimal
                && arms[0].1.receipt.input_hash == fixture.registration.receipt().input_hash,
            "lost ACK changed identity, input or original deadline"
        );
        full.reserve_prospective(target, context.cancel_generation().clone(), true)
            .await?;
        Ok(())
    }
    .await;
    native.finish().await;
    gateway.finish().await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_cleanup_reconciles_same_pending_after_writer_ack_loss() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_gateway(&origin, true));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let exercise =
        boxed_execution_phase(|| exercise_import_cleanup(&fixture, &origin, &posts)).await;
    let stopped = gateway.finish().await;
    exercise.and(stopped)
}

async fn exercise_import_cleanup(
    fixture: &BoundaryFixture,
    origin: &str,
    posts: &Posts,
) -> Result<()> {
    let context = context(fixture, origin).await?;
    let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
    let executor = BatchExecutor::new(
        writer.clone(),
        EnforcerClient::unavailable_for_test(context.config())?,
        Arc::new(NativeHostClock::new()?),
    );
    let operation = fixture.intent.operation_id();
    let execution = Execution::open(&executor, operation, &context).await?;
    let arm = fixture.registration.arm();
    let ArmSubjectV1::Helper {
        helper_id,
        purpose: HelperPurposeV1::Import,
        ..
    } = &arm.subject
    else {
        return Err(anyhow!("fixture must contain an acknowledged Import Arm"));
    };
    let arm_receipt = fixture.registration.receipt();
    // Both requests are synthetic data. No runtime or guardian can consume the claim.
    boxed_execution_phase(|| {
        execution.rpc(Operation::HelperClaim {
            request: HelperStartClaimV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: helper_id.clone(),
                emitter_id: Uuid::new_v4().to_string(),
                arm_receipt: arm_receipt.clone(),
                clock_check: arm.clock.clone(),
            },
            response: None,
        })
    })
    .await
    .context("seed durable Import claim")?;
    let finished_at = "2026-10-30T12:00:02Z".to_owned();
    boxed_execution_phase(|| {
        execution.rpc(Operation::HelperObservation {
            request: HelperObservationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: helper_id.clone(),
                arm_receipt: arm_receipt.clone(),
                verification: None,
                observation: RuntimeObservationV1 {
                    inspection: arm.inspection.clone(),
                    observed_at: finished_at.clone(),
                    status: RuntimeStatusV1::Exited,
                    running: Some(false),
                    started_at: Some("2026-10-30T12:00:00Z".into()),
                    finished_at: Some(finished_at),
                    exit_code: Some(0),
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
            },
            response: None,
        })
    })
    .await
    .context("seed durable Import terminal observation")?;

    let request = HelperCleanupV1 {
        version: 1,
        operation_id: Uuid::new_v4().to_string(),
        helper_id: helper_id.clone(),
        arm_receipt: arm_receipt.clone(),
        removed: true,
        error: None,
    };
    let pending = Operation::HelperCleanup {
        request: request.clone(),
        response: None,
    };
    let audit_head = fixture.store.head()?;
    let posts_before = posts.total.load(Ordering::SeqCst);
    let expected = writer
        .load(operation)
        .await?
        .context("terminal Import job missing")?
        .head()
        .clone();
    let revision = expected.revision();
    let mut barrier = writer
        .cleanup_advance_reply_barrier_for_test(operation, expected, request.input_hash()?)
        .await?;
    let mut attempt = boxed_execution_phase(|| execution.rpc(pending.clone()));
    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_secs(30);
    let failure = tokio::select! {
        result = &mut attempt => {
            let category = match result {
                Ok(_) => "ok".to_owned(),
                Err(error) => error.downcast_ref::<JournalError>()
                    .map_or_else(|| "non_journal_error".to_owned(), |error| format!("{error:?}")),
            };
            Some(("Cleanup returned before its Writer reply barrier", category))
        }
        reached = tokio::time::timeout_at(deadline, barrier.entered()) => reached
            .err()
            .map(|_| ("Cleanup did not reach its real Writer reply barrier", "deadline_elapsed".to_owned())),
    };
    if let Some((message, category)) = failure {
        let sampled = tokio::time::Instant::now();
        let http_cleanup_entries = posts.cleanup.load(Ordering::SeqCst);
        let http_new_post_entries = posts.total.load(Ordering::SeqCst) - posts_before;
        let trace = barrier
            .cleanup_trace_for_test(started.into_std(), sampled.min(deadline).into_std())
            .unwrap_or_else(|| "UNKNOWN".to_owned());
        drop(attempt);
        drop(barrier);
        return Err(anyhow!(
            "{message}; cleanup_trace cause={category} observed_ms={} {trace} http_cleanup_path_entries_at_sample={http_cleanup_entries} http_post_entries_since_seed_at_sample={http_new_post_entries}",
            sampled.duration_since(started).as_millis()
        ));
    }
    drop(barrier);
    let error = attempt
        .await
        .err()
        .context("lost Writer ACK accepted for Cleanup")?;
    ensure!(
        matches!(error.downcast_ref::<JournalError>(), Some(JournalError::Io)),
        "expected the Writer's uncertain publication error"
    );
    let (pending_revision, saved) = import_cleanup_checkpoint(&execution).await?;
    ensure!(
        pending_revision == revision + 1 && same(&saved, &pending)?,
        "the exact pending Cleanup must have committed before the lost ACK"
    );
    ensure!(
        posts.total.load(Ordering::SeqCst) == posts_before
            && posts.cleanup.load(Ordering::SeqCst) == 0
            && fixture
                .store
                .worker_operation(&request.operation_id)?
                .is_none()
            && fixture.store.head()? == audit_head,
        "Cleanup reached the gateway or Store before the Writer returned an ACK"
    );
    drop(execution);

    let resumed = Execution::open(&executor, operation, &context).await?;
    boxed_execution_phase(|| resumed.reconcile_pending()).await?;
    let (ack_revision, saved) = import_cleanup_checkpoint(&resumed).await?;
    ensure!(
        ack_revision == pending_revision + 1 && same(&without_response(&saved), &pending)?,
        "reconciliation must ACK the original Cleanup request"
    );
    let Operation::HelperCleanup {
        response: Some(ack),
        ..
    } = saved
    else {
        return Err(anyhow!("durable Cleanup ACK missing after reconciliation"));
    };
    let receipt = fixture
        .store
        .worker_operation(&request.operation_id)?
        .context("reconciled Cleanup Store receipt missing")?;
    ensure!(
        posts.total.load(Ordering::SeqCst) == posts_before + 1
            && posts.cleanup.load(Ordering::SeqCst) == 1
            && fixture.store.head()? == audit_head + 1
            && receipt == ack
            && ack.audit_seq == audit_head + 1
            && ack.operation_id == request.operation_id
            && ack.input_hash == request.input_hash()?
            && ack.worker_id.as_deref() == Some(arm_receipt.worker_id.as_str())
            && ack.revision.is_none(),
        "reconciliation must persist one matching Store receipt and journal ACK"
    );
    Ok(())
}

async fn import_cleanup_checkpoint(execution: &Execution<'_>) -> Result<(u64, Operation)> {
    let (job, draft) = execution.load().await?;
    let mut cleanups = draft
        .operations
        .into_iter()
        .filter(|op| matches!(op, Operation::HelperCleanup { .. }));
    let cleanup = cleanups
        .next()
        .context("Cleanup missing in the durable journal")?;
    ensure!(
        cleanups.next().is_none(),
        "multiple Cleanup operations in the durable journal"
    );
    Ok((job.head().revision(), cleanup))
}

/// How the commit of a fresh EmitOnce claim acknowledgement reaches the writer.
#[derive(Clone, Copy)]
enum ClaimAckFault {
    /// The ACK becomes durable, then its writer reply is an error.
    DurableReplyLost,
    /// The ACK fails before its head is published, then the reply is an error.
    NotPublished,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_claim_ack_with_a_lost_writer_reply_continues_once_from_the_exact_durable_head()
-> Result<()> {
    claim_ack_case(ClaimAckFault::DurableReplyLost).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpublished_claim_ack_with_a_writer_error_fails_closed_after_the_reread() -> Result<()> {
    claim_ack_case(ClaimAckFault::NotPublished).await
}

async fn claim_ack_case(fault: ClaimAckFault) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_gateway(&origin, true));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let exercise =
        boxed_execution_phase(|| exercise_claim_ack(&fixture, &origin, &posts, fault)).await;
    let stopped = gateway.finish().await;
    exercise.and(stopped)
}

async fn exercise_claim_ack(
    fixture: &BoundaryFixture,
    origin: &str,
    posts: &Posts,
    fault: ClaimAckFault,
) -> Result<()> {
    use super::super::journal::{acknowledged, emits_once};
    let context = context(fixture, origin).await?;
    let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
    let executor = BatchExecutor::new(
        writer.clone(),
        EnforcerClient::unavailable_for_test(context.config())?,
        Arc::new(NativeHostClock::new()?),
    );
    let operation = fixture.intent.operation_id();
    let execution = Execution::open(&executor, operation, &context).await?;
    let arm = fixture.registration.arm();
    let ArmSubjectV1::Helper {
        helper_id,
        purpose: HelperPurposeV1::Import,
        ..
    } = &arm.subject
    else {
        return Err(anyhow!("fixture must contain an acknowledged Import Arm"));
    };
    let claim = Operation::HelperClaim {
        request: HelperStartClaimV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            helper_id: helper_id.clone(),
            emitter_id: Uuid::new_v4().to_string(),
            arm_receipt: fixture.registration.receipt().clone(),
            clock_check: arm.clock.clone(),
        },
        response: None,
    };
    let claim_key = operation_key(&claim);
    let saved_claim = |draft: &Draft| {
        draft
            .operations
            .iter()
            .find(|op| operation_key(op) == claim_key)
            .cloned()
            .context("claim missing in the durable journal")
    };
    // The guard only releases the actor after the real journal call; the
    // injected outcome applies to the claim ACK commit, not the pending one.
    let barrier = match fault {
        ClaimAckFault::DurableReplyLost => writer.claim_ack_reply_barrier_for_test(true).await?,
        ClaimAckFault::NotPublished => writer.claim_ack_publication_failure_for_test().await?,
    };
    drop(barrier);
    let result = boxed_execution_phase(|| execution.rpc_checked(claim.clone(), None)).await;
    ensure!(
        posts.claim.load(Ordering::SeqCst) == 1,
        "exactly one claim reaches the gateway"
    );
    match fault {
        ClaimAckFault::DurableReplyLost => {
            let (completed, fresh) =
                result.context("an exact durable claim ACK was treated as lost")?;
            ensure!(
                fresh && emits_once(&completed),
                "this execution keeps its single fresh EmitOnce permission"
            );
            let (_, durable) = execution.load().await?;
            ensure!(
                same(&saved_claim(&durable)?, &completed)?,
                "the continued ACK must be the durable head's ACK"
            );
            drop(execution);
            // A restarted execution has no in-memory permission: the durable
            // ACK replays without a fresh start and without another claim.
            let resumed = Execution::open(&executor, operation, &context).await?;
            let (replayed, fresh) =
                boxed_execution_phase(|| resumed.rpc_checked(claim.clone(), None)).await?;
            ensure!(
                !fresh && same(&replayed, &completed)?,
                "a replayed claim must stay ObserveOnly"
            );
            ensure!(
                posts.claim.load(Ordering::SeqCst) == 1,
                "a replayed claim must not reach the gateway again"
            );
        }
        ClaimAckFault::NotPublished => {
            let error = result
                .err()
                .context("an unpublished claim ACK must fail closed")?;
            ensure!(
                matches!(error.downcast_ref::<JournalError>(), Some(JournalError::Io)),
                "the unknown publication keeps its writer error"
            );
            let (_, durable) = execution.load().await?;
            ensure!(
                !acknowledged(&saved_claim(&durable)?),
                "no claim ACK may be durable after an unpublished commit"
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PendingClaimScenario {
    Transient429,
    DroppedCommittedResponse,
    CancelledBeforeRetry,
}

async fn created_worker_owned(
    execution: &Execution<'_>,
    authority: &crate::runtime::RuntimeAuthority,
    operation: Uuid,
) -> Result<OwnedContainerSnapshot> {
    let worker = boxed_execution_phase(|| execution.mutate(WorkerTransitionV1::CreateIssued))
        .await
        .context("issue worker create")?;
    let cid = "d".repeat(64);
    let fingerprint = "e".repeat(64);
    let fp_version = worker
        .launch
        .security_preset
        .configuration_fingerprint_version();
    let owned: OwnedContainerSnapshot = serde_json::from_value(serde_json::json!({
        "handle": {
            "authority_fingerprint": authority.fingerprint(),
            "session": worker.launch.session_id,
            "operation": operation,
            "id": cid,
            "name": worker.attempt.stable_name,
            "configuration_fingerprint_version": fp_version,
        },
        "observation": {
            "id": cid,
            "name": worker.attempt.stable_name,
            "image_id": worker.launch.image_id,
            "restart_count": 0,
            "process": {
                "status": "created",
                "running": false,
                "started_at": null,
                "finished_at": null,
                "exit_code": null,
                "oom_killed": false,
            },
            "allocation": {
                "cpu": {
                    "quota": u64::from(worker.launch.cpu_millis) * 100,
                    "period": 100_000,
                },
                "memory_bytes": worker.launch.memory_bytes,
                "pids_limit": worker.launch.pids_limit,
            },
            "configuration_fingerprint": fingerprint,
            "configuration_fingerprint_version": fp_version,
            "observed_at": "2026-10-30T12:00:00Z",
            "diagnostics": [],
        }
    }))?;
    execution.commit_worker_ownership(&owned).await?;
    let inspection = managed::inspection(&worker, &owned.observation)?;
    boxed_execution_phase(|| execution.mutate(WorkerTransitionV1::Created { inspection }))
        .await
        .context("acknowledge created worker")?;
    Ok(owned)
}

async fn complete_import_and_prepare_verification_helper(
    execution: &Execution<'_>,
    authority: &crate::runtime::RuntimeAuthority,
) -> Result<(HelperPreparationV1, OwnedContainerSnapshot, String, String)> {
    let (_, draft) = execution.load().await?;
    let worker = draft.worker()?.clone();
    let (import_arm, import_arm_receipt, import_helper_id) = draft
        .operations
        .iter()
        .find_map(|op| match op {
            Operation::Arm {
                request,
                response: Some(response),
                ..
            } => match &request.subject {
                ArmSubjectV1::Helper {
                    helper_id,
                    purpose: HelperPurposeV1::Import,
                    ..
                } => Some((request.clone(), response.receipt.clone(), helper_id.clone())),
                _ => None,
            },
            _ => None,
        })
        .context("acknowledged Import Arm missing")?;
    let clock_check = NativeHostClock::new()?.sample()?;
    let (claim_res, _) = boxed_execution_phase(|| {
        execution.rpc(Operation::HelperClaim {
            request: HelperStartClaimV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: import_helper_id.clone(),
                emitter_id: Uuid::new_v4().to_string(),
                arm_receipt: import_arm_receipt.clone(),
                clock_check,
            },
            response: None,
        })
    })
    .await?;
    ensure!(
        matches!(
            claim_res,
            Operation::HelperClaim {
                response: Some(_),
                ..
            }
        ),
        "Import HelperClaim was not acknowledged"
    );
    let (obs_res, _) = boxed_execution_phase(|| {
        execution.rpc(Operation::HelperObservation {
            request: HelperObservationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: import_helper_id.clone(),
                arm_receipt: import_arm_receipt.clone(),
                observation: RuntimeObservationV1 {
                    inspection: import_arm.inspection.clone(),
                    observed_at: "2026-10-30T12:00:02Z".into(),
                    status: RuntimeStatusV1::Exited,
                    running: Some(false),
                    started_at: Some("2026-10-30T12:00:00Z".into()),
                    finished_at: Some("2026-10-30T12:00:01Z".into()),
                    exit_code: Some(0),
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
                verification: None,
            },
            response: None,
        })
    })
    .await?;
    let Operation::HelperObservation {
        response: Some(import_terminal),
        ..
    } = obs_res
    else {
        return Err(anyhow!("Import HelperObservation was not acknowledged"));
    };

    let verify_id = Uuid::new_v4();
    let verify_policy =
        helper_execution_policy_v1(&worker, HelperPurposeV1::ImportVerification, verify_id)?;
    let manifest_digest = worker.launch.workspace_manifest_digest.clone();
    let verify_permission = HelperPermissionV1::ImportVerification {
        import_helper_id: import_helper_id.clone(),
        import_arm: import_arm_receipt,
        import_terminal,
        manifest_digest: manifest_digest.clone(),
    };
    let prepared =
        HelperPreparationV1::new(verify_policy.clone(), verify_permission.clone(), None)?;
    execution
        .patch(|draft| {
            draft.helpers.push(prepared.clone());
            Ok(())
        })
        .await?;
    let cid = format!("{:064x}", verify_id.as_u128());
    let fp_version = verify_policy
        .security_preset
        .configuration_fingerprint_version();
    let fingerprint = "b".repeat(64);
    let verify_owned: OwnedContainerSnapshot = serde_json::from_value(serde_json::json!({
        "handle": {
            "authority_fingerprint": authority.fingerprint(),
            "session": worker.launch.session_id,
            "operation": verify_id,
            "id": cid,
            "name": verify_policy.stable_name,
            "configuration_fingerprint_version": fp_version,
        },
        "observation": {
            "id": cid,
            "name": verify_policy.stable_name,
            "image_id": verify_policy.image_id,
            "restart_count": 0,
            "process": {
                "status": "created",
                "running": false,
                "started_at": null,
                "finished_at": null,
                "exit_code": null,
                "oom_killed": false,
            },
            "allocation": {
                "cpu": {
                    "quota": u64::from(verify_policy.cpu_millis) * 100,
                    "period": 100_000,
                },
                "memory_bytes": verify_policy.memory_bytes,
                "pids_limit": verify_policy.pids_limit,
            },
            "configuration_fingerprint": fingerprint,
            "configuration_fingerprint_version": fp_version,
            "observed_at": "2026-10-30T12:00:00Z",
            "diagnostics": [],
        }
    }))?;
    let verify_helper =
        HelperPreparationV1::new(verify_policy, verify_permission, Some(verify_owned.clone()))?;
    execution
        .patch(|draft| {
            let slot = draft
                .helpers
                .iter_mut()
                .find(|h| h.policy().helper_id == verify_helper.policy().helper_id)
                .context("prepared ImportVerification helper missing")?;
            *slot = verify_helper.clone();
            Ok(())
        })
        .await?;
    Ok((
        verify_helper,
        verify_owned,
        import_helper_id,
        manifest_digest,
    ))
}

async fn seed_verified_import(
    execution: &Execution<'_>,
    authority: &crate::runtime::RuntimeAuthority,
    native: &mut ProspectiveFixture,
) -> Result<()> {
    let (verify_helper, verify_owned, import_helper_id, manifest_digest) =
        complete_import_and_prepare_verification_helper(execution, authority).await?;
    native.install_for_operation(verify_owned.handle.operation_id());
    let directive = boxed_execution_phase(|| {
        execution.arm_and_claim_bound(
            authority,
            verify_owned.clone(),
            Some((verify_helper.policy(), verify_helper.permission())),
        )
    })
    .await?;
    ensure!(matches!(directive, PrearmedStartDirective::EmitOnce(_)));
    drop(directive);
    let (_, after_claim) = execution.load().await?;
    let (verify_arm, verify_receipt) = after_claim
        .operations
        .iter()
        .find_map(|op| match op {
            Operation::Arm {
                request,
                response: Some(response),
                ..
            } if matches!(
                &request.subject,
                ArmSubjectV1::Helper { helper_id, .. }
                    if helper_id == &verify_helper.policy().helper_id
            ) =>
            {
                Some((request.clone(), response.receipt.clone()))
            }
            _ => None,
        })
        .context("acknowledged ImportVerification Arm missing")?;
    let (obs_ack, _) = boxed_execution_phase(|| {
        execution.rpc(Operation::HelperObservation {
            request: HelperObservationV1 {
                version: 1,
                operation_id: Uuid::new_v4().to_string(),
                helper_id: verify_helper.policy().helper_id.clone(),
                arm_receipt: verify_receipt,
                observation: RuntimeObservationV1 {
                    inspection: verify_arm.inspection.clone(),
                    observed_at: "2026-10-30T12:00:02Z".into(),
                    status: RuntimeStatusV1::Exited,
                    running: Some(false),
                    started_at: Some("2026-10-30T12:00:00Z".into()),
                    finished_at: Some("2026-10-30T12:00:01Z".into()),
                    exit_code: Some(0),
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
                verification: Some(ImportVerificationReportV1 {
                    import_helper_id,
                    expected_manifest_digest: manifest_digest.clone(),
                    observed_manifest_digest: manifest_digest,
                }),
            },
            response: None,
        })
    })
    .await?;
    ensure!(matches!(
        obs_ack,
        Operation::HelperObservation {
            response: Some(_),
            ..
        }
    ));
    boxed_execution_phase(|| execution.retire_observed_terminal_arm(&verify_arm.operation_id))
        .await?;
    Ok(())
}

async fn run_pending_worker_claim_case(scenario: PendingClaimScenario) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_gateway(&origin, true));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let context = context(&fixture, &origin).await?;
    let mut native = ProspectiveFixture::start(fixture.journal.scope().installation_id(), 2).await;
    let operation = fixture.intent.operation_id();
    native.install_for_operation(operation);
    let full = native.client().await;
    let authority = fixture.registration.prospective()?.authority().clone();
    let result = async {
        let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
        let executor = BatchExecutor::new(
            writer.clone(),
            ExecutionEnforcerV1::Full3(full.clone()),
            Arc::new(NativeHostClock::new()?),
        );
        let execution = Execution::open(&executor, operation, &context).await?;
        seed_verified_import(&execution, &authority, &mut native).await?;
        let owned = created_worker_owned(&execution, &authority, operation).await?;
        let worker_id = execution.load().await?.1.worker()?.worker_id.clone();
        let arm_base = posts.arm.load(Ordering::SeqCst);
        let claim_base = posts.claim.load(Ordering::SeqCst);

        match scenario {
            PendingClaimScenario::Transient429 | PendingClaimScenario::CancelledBeforeRetry => {
                posts.reject_next_claim_429.store(true, Ordering::SeqCst);
            }
            PendingClaimScenario::DroppedCommittedResponse => {
                posts.drop_next_claim_response.store(true, Ordering::SeqCst);
            }
        }
        let first = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(&authority, owned.clone(), None)
        })
        .await;
        let first_err = first
            .err()
            .context("injected claim transport/429 failure must fail the first attempt")?;
        let arm_posts = posts.arm.load(Ordering::SeqCst);
        let claim_posts = posts.claim.load(Ordering::SeqCst);
        ensure!(
            arm_posts == arm_base + 1 && claim_posts == claim_base + 1,
            "first attempt must issue exactly one Arm and one WorkerClaim (arm_posts={arm_posts}, arm_base={arm_base}, claim_posts={claim_posts}, claim_base={claim_base}, err={first_err:#})"
        );
        let (_, draft) = execution.load().await?;
        let pending_claims: Vec<_> = draft
            .operations
            .iter()
            .filter_map(|op| match op {
                Operation::WorkerClaim {
                    request,
                    response: None,
                } => Some(request.clone()),
                _ => None,
            })
            .collect();
        ensure!(
            pending_claims.len() == 1,
            "exactly one pending WorkerClaim must be durable after the transient failure"
        );
        let orig_claim = pending_claims[0].clone();
        let store_worker_before = fixture
            .store
            .worker(&worker_id)?
            .context("worker missing in Store")?;
        match scenario {
            PendingClaimScenario::Transient429 | PendingClaimScenario::CancelledBeforeRetry => {
                ensure!(
                    store_worker_before.state == WorkerStateV1::Created,
                    "429 refusal must leave the worker in Created, not StartIssued"
                );
            }
            PendingClaimScenario::DroppedCommittedResponse => {
                ensure!(
                    store_worker_before.state == WorkerStateV1::StartIssued,
                    "dropped response after commit must have transitioned Store to StartIssued"
                );
            }
        }

        // reconcile_pending must NOT consume or discard pending WorkerClaim without live readiness.
        boxed_execution_phase(|| execution.reconcile_pending()).await?;
        ensure!(
            posts.claim.load(Ordering::SeqCst) == claim_base + 1,
            "reconcile_pending must not blindly replay pending WorkerClaim without enforcer readiness"
        );
        let (_, after_reconcile) = execution.load().await?;
        ensure!(
            after_reconcile.operations.iter().any(|op| matches!(
                op,
                Operation::WorkerClaim { request, response: None }
                    if request.operation_id == orig_claim.operation_id
            )),
            "pending WorkerClaim must remain unacknowledged after reconcile_pending"
        );

        if matches!(scenario, PendingClaimScenario::CancelledBeforeRetry) {
            context.cancel_generation().invalidate();
            let refused = boxed_execution_phase(|| {
                execution.arm_and_claim_bound(&authority, owned.clone(), None)
            })
            .await;
            ensure!(
                refused.is_err(),
                "cancelled generation must refuse pending claim retry"
            );
            ensure!(
                posts.claim.load(Ordering::SeqCst) == claim_base + 1,
                "cancelled pending claim retry must not send any HTTP claim"
            );
            let store_worker = fixture
                .store
                .worker(&worker_id)?
                .context("worker missing in Store")?;
            ensure!(
                store_worker.state == WorkerStateV1::Created,
                "cancelled pending claim retry must not strand quota in StartIssued"
            );
            return Ok(());
        }

        let second = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(&authority, owned.clone(), None)
        })
        .await?;
        ensure!(
            posts.arm.load(Ordering::SeqCst) == arm_base + 1
                && posts.claim.load(Ordering::SeqCst) == claim_base + 2,
            "retry must reuse the acknowledged Arm and re-POST the exact stored WorkerClaim once"
        );
        let (_, after_retry) = execution.load().await?;
        let stored_claims: Vec<_> = after_retry
            .operations
            .iter()
            .filter_map(|op| match op {
                Operation::WorkerClaim { request, response } => {
                    Some((request.clone(), response.clone()))
                }
                _ => None,
            })
            .collect();
        ensure!(
            stored_claims.len() == 1
                && stored_claims[0].0.operation_id == orig_claim.operation_id
                && stored_claims[0].0.emitter_id == orig_claim.emitter_id,
            "retry must keep the exact single stored claim operation_id and emitter_id"
        );
        let ack = stored_claims[0]
            .1
            .as_ref()
            .context("retried WorkerClaim must now be durably acknowledged")?;
        match scenario {
            PendingClaimScenario::Transient429 => {
                ensure!(
                    matches!(second, PrearmedStartDirective::EmitOnce(_)),
                    "fresh EmitOnce after transient 429 must return EmitOnce, not ObserveOnly"
                );
                ensure!(
                    ack.disposition == Some(ClaimDispositionV1::EmitOnce)
                        && ack.worker.state == WorkerStateV1::StartIssued
                        && ack.worker.attempt.start_operation_id.as_deref()
                            == Some(orig_claim.operation_id.as_str()),
                    "durable ACK must record the fresh EmitOnce StartIssued transition"
                );
            }
            PendingClaimScenario::DroppedCommittedResponse => {
                ensure!(
                    matches!(second, PrearmedStartDirective::ObserveOnly),
                    "AlreadyConsumed replay must strictly stay ObserveOnly and never double-start"
                );
                ensure!(
                    ack.disposition == Some(ClaimDispositionV1::AlreadyConsumed),
                    "durable ACK must record AlreadyConsumed on gateway replay"
                );
            }
            PendingClaimScenario::CancelledBeforeRetry => unreachable!(),
        }
        drop(second);

        // Any subsequent retry after durable ACK must remain ObserveOnly with zero HTTP calls.
        let third = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(&authority, owned.clone(), None)
        })
        .await?;
        ensure!(
            matches!(third, PrearmedStartDirective::ObserveOnly),
            "retrying an already acknowledged claim must remain ObserveOnly"
        );
        ensure!(
            posts.arm.load(Ordering::SeqCst) == arm_base + 1
                && posts.claim.load(Ordering::SeqCst) == claim_base + 2,
            "acknowledged claim replay must emit zero extra Arm or WorkerClaim HTTP requests"
        );
        Ok(())
    }
    .await;
    native.finish().await;
    gateway.finish().await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_429_on_worker_claim_recovers_emit_once_without_stranding_quota() -> Result<()> {
    Box::pin(run_pending_worker_claim_case(
        PendingClaimScenario::Transient429,
    ))
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_worker_claim_response_after_commit_stays_observe_only_on_retry() -> Result<()> {
    Box::pin(run_pending_worker_claim_case(
        PendingClaimScenario::DroppedCommittedResponse,
    ))
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_generation_before_pending_claim_retry_refuses_before_http() -> Result<()> {
    Box::pin(run_pending_worker_claim_case(
        PendingClaimScenario::CancelledBeforeRetry,
    ))
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_429_on_helper_claim_recovers_emit_once_without_duplicating_claim() -> Result<()>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_gateway(&origin, true));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let context = context(&fixture, &origin).await?;
    let mut native = ProspectiveFixture::start(fixture.journal.scope().installation_id(), 2).await;
    let operation = fixture.intent.operation_id();
    let authority = fixture.registration.prospective()?.authority().clone();
    let full = native.client().await;
    let result = async {
        let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
        let executor = BatchExecutor::new(
            writer.clone(),
            ExecutionEnforcerV1::Full3(full.clone()),
            Arc::new(NativeHostClock::new()?),
        );
        let execution = Execution::open(&executor, operation, &context).await?;
        let (helper, helper_owned, _, _) =
            complete_import_and_prepare_verification_helper(&execution, &authority).await?;
        let target_helper_id = helper.policy().helper_id.clone();
        native.install_for_operation(helper_owned.handle.operation_id());
        let arm_base = posts.arm.load(Ordering::SeqCst);
        let claim_base = posts.claim.load(Ordering::SeqCst);

        posts.reject_next_claim_429.store(true, Ordering::SeqCst);
        let first = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(
                &authority,
                helper_owned.clone(),
                Some((helper.policy(), helper.permission())),
            )
        })
        .await;
        ensure!(
            first.is_err(),
            "injected 429 on HelperClaim must fail the first attempt"
        );
        ensure!(
            posts.arm.load(Ordering::SeqCst) == arm_base + 1
                && posts.claim.load(Ordering::SeqCst) == claim_base + 1,
            "first helper attempt must issue one Arm and one HelperClaim"
        );
        let (_, after_429) = execution.load().await?;
        let orig_claim = after_429
            .operations
            .iter()
            .find_map(|op| match op {
                Operation::HelperClaim {
                    request,
                    response: None,
                } if request.helper_id == target_helper_id => Some(request.clone()),
                _ => None,
            })
            .context("pending HelperClaim missing after 429")?;

        boxed_execution_phase(|| execution.reconcile_pending()).await?;
        ensure!(
            posts.claim.load(Ordering::SeqCst) == claim_base + 1,
            "reconcile_pending must not blindly replay pending HelperClaim"
        );

        let second = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(
                &authority,
                helper_owned.clone(),
                Some((helper.policy(), helper.permission())),
            )
        })
        .await?;
        ensure!(
            matches!(second, PrearmedStartDirective::EmitOnce(_)),
            "retried HelperClaim after transient 429 must recover EmitOnce"
        );
        ensure!(
            posts.arm.load(Ordering::SeqCst) == arm_base + 1
                && posts.claim.load(Ordering::SeqCst) == claim_base + 2,
            "retried HelperClaim must reuse the acknowledged Arm and POST once"
        );
        let (_, after_retry) = execution.load().await?;
        let stored_claims: Vec<_> = after_retry
            .operations
            .iter()
            .filter_map(|op| match op {
                Operation::HelperClaim { request, response }
                    if request.helper_id == target_helper_id =>
                {
                    Some((request.clone(), response.clone()))
                }
                _ => None,
            })
            .collect();
        ensure!(
            stored_claims.len() == 1
                && stored_claims[0].0.operation_id == orig_claim.operation_id
                && stored_claims[0].0.emitter_id == orig_claim.emitter_id
                && stored_claims[0]
                    .1
                    .as_ref()
                    .is_some_and(|ack| ack.disposition == ClaimDispositionV1::EmitOnce),
            "retried HelperClaim must preserve exact stored operation_id and emitter_id"
        );
        drop(second);

        let third = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(
                &authority,
                helper_owned.clone(),
                Some((helper.policy(), helper.permission())),
            )
        })
        .await?;
        ensure!(
            matches!(third, PrearmedStartDirective::ObserveOnly)
                && posts.claim.load(Ordering::SeqCst) == claim_base + 2,
            "acknowledged HelperClaim retry must stay ObserveOnly with zero extra HTTP"
        );
        Ok(())
    }
    .await;
    native.finish().await;
    gateway.finish().await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observed_terminal_helper_and_worker_retire_local_slots_with_final() -> Result<()> {
    use crate::broker::retirement::RetirementReasonV1;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_gateway(&origin, true));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let context = context(&fixture, &origin).await?;
    // Strictly ONE enforcer slot: the Worker Arm below can ONLY be admitted if
    // the completed ImportVerification Helper Arm genuinely retired its slot via ObservedTerminal.
    let mut native = ProspectiveFixture::start(fixture.journal.scope().installation_id(), 1).await;
    let operation = fixture.intent.operation_id();
    let authority = fixture.registration.prospective()?.authority().clone();
    let full = native.client().await;
    let result = async {
        let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
        let executor = BatchExecutor::new(
            writer.clone(),
            ExecutionEnforcerV1::Full3(full.clone()),
            Arc::new(NativeHostClock::new()?),
        );
        let execution = Execution::open(&executor, operation, &context).await?;
        let (helper, helper_owned, import_helper_id, manifest_digest) =
            complete_import_and_prepare_verification_helper(&execution, &authority).await?;
        let helper_op = helper_owned.handle.operation_id();
        native.install_for_operation(helper_op);
        if helper_op != operation {
            native.install_for_operation(operation);
        }

        // Phase 1: ImportVerification Helper Arm -> EmitOnce -> gateway-acked terminal HelperObservation -> ObservedTerminal Final.
        let helper_directive = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(
                &authority,
                helper_owned.clone(),
                Some((helper.policy(), helper.permission())),
            )
        })
        .await?;
        ensure!(
            matches!(helper_directive, PrearmedStartDirective::EmitOnce(_)),
            "fresh helper claim must emit once"
        );
        drop(helper_directive);
        let (_, after_helper_claim) = execution.load().await?;
        let (helper_arm, helper_receipt) = after_helper_claim
            .operations
            .iter()
            .find_map(|op| match op {
                Operation::Arm {
                    request,
                    response: Some(response),
                    ..
                } if matches!(
                    &request.subject,
                    ArmSubjectV1::Helper { helper_id, .. } if helper_id == &helper.policy().helper_id
                ) =>
                {
                    Some((request.clone(), response.receipt.clone()))
                }
                _ => None,
            })
            .context("acknowledged helper Arm missing")?;
        ensure!(
            full.status().await?.slot_count() == 1 && full.has_local_slot(&helper_arm.operation_id)?,
            "active helper Arm must occupy the single enforcer slot before terminal observation"
        );

        // Retiring BEFORE gateway-acknowledged terminal observation must be refused/skipped.
        boxed_execution_phase(|| execution.retire_observed_terminal_arm(&helper_arm.operation_id))
            .await?;
        ensure!(
            full.status().await?.slot_count() == 1 && full.has_local_slot(&helper_arm.operation_id)?,
            "unobserved helper Arm must never retire before gateway-acknowledged terminal"
        );

        let helper_terminal = HelperObservationV1 {
            version: 1,
            operation_id: Uuid::new_v4().to_string(),
            helper_id: helper.policy().helper_id.clone(),
            arm_receipt: helper_receipt,
            observation: RuntimeObservationV1 {
                inspection: helper_arm.inspection.clone(),
                observed_at: "2026-10-30T12:00:02Z".into(),
                status: RuntimeStatusV1::Exited,
                running: Some(false),
                started_at: Some("2026-10-30T12:00:00Z".into()),
                finished_at: Some("2026-10-30T12:00:01Z".into()),
                exit_code: Some(0),
                oom_killed: Some(false),
                restart_count: Some(0),
            },
            verification: Some(ImportVerificationReportV1 {
                import_helper_id,
                expected_manifest_digest: manifest_digest.clone(),
                observed_manifest_digest: manifest_digest,
            }),
        };
        let (helper_obs_ack, _) = boxed_execution_phase(|| {
            execution.rpc(Operation::HelperObservation {
                request: helper_terminal,
                response: None,
            })
        })
        .await?;
        ensure!(
            matches!(
                helper_obs_ack,
                Operation::HelperObservation {
                    response: Some(_),
                    ..
                }
            ),
            "helper terminal observation must be acknowledged by gateway"
        );
        boxed_execution_phase(|| execution.retire_observed_terminal_arm(&helper_arm.operation_id))
            .await?;
        ensure!(
            full.status().await?.slot_count() == 0
                && !full.has_local_slot(&helper_arm.operation_id)?,
            "ObservedTerminal retirement must free both native and local slots for the helper"
        );
        full.require_admission_ready()
            .await
            .context("EnforcerFullClientV3 must remain healthy after ObservedTerminal retirement")?;
        let (after_helper_retire, _) = execution.load().await?;
        let helper_retirements = after_helper_retire
            .broker_checkpoint_v5()
            .context("V5 checkpoint missing after helper retirement")?
            .retirements();
        ensure!(
            helper_retirements.len() == 1
                && helper_retirements[0].finalized().is_some()
                && *helper_retirements[0].request().identity().reason()
                    == RetirementReasonV1::ObservedTerminal
                && helper_retirements[0].request().identity().arm().operation_id
                    == helper_arm.operation_id,
            "helper retirement must persist Final with RetirementReasonV1::ObservedTerminal"
        );

        // Phase 2: Worker Arm reuses the exact same single max_slots=1 enforcer!
        let worker_owned = created_worker_owned(&execution, &authority, operation).await?;
        let worker_directive = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(&authority, worker_owned.clone(), None)
        })
        .await?;
        ensure!(
            matches!(worker_directive, PrearmedStartDirective::EmitOnce(_)),
            "worker Arm must acquire the freed max_slots=1 slot and emit once"
        );
        drop(worker_directive);
        let (_, after_worker_claim) = execution.load().await?;
        let worker_arm = after_worker_claim
            .operations
            .iter()
            .find_map(|op| match op {
                Operation::Arm {
                    request,
                    response: Some(_),
                    ..
                } if matches!(request.subject, ArmSubjectV1::Worker) => Some(request.clone()),
                _ => None,
            })
            .context("acknowledged worker Arm missing")?;
        ensure!(
            full.status().await?.slot_count() == 1
                && full.has_local_slot(&worker_arm.operation_id)?,
            "active worker Arm must occupy the single enforcer slot"
        );
        boxed_execution_phase(|| {
            execution.mutate(WorkerTransitionV1::Observe {
                observation: RuntimeObservationV1 {
                    inspection: worker_arm.inspection.clone(),
                    observed_at: "2026-10-30T12:00:03Z".into(),
                    status: RuntimeStatusV1::Running,
                    running: Some(true),
                    started_at: Some("2026-10-30T12:00:03Z".into()),
                    finished_at: None,
                    exit_code: None,
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
            })
        })
        .await?;
        boxed_execution_phase(|| execution.retire_observed_terminal_worker()).await?;
        ensure!(
            full.status().await?.slot_count() == 1
                && full.has_local_slot(&worker_arm.operation_id)?,
            "still-running worker must never retire before Terminal observation"
        );

        let terminal_worker = boxed_execution_phase(|| {
            execution.mutate(WorkerTransitionV1::Observe {
                observation: RuntimeObservationV1 {
                    inspection: worker_arm.inspection.clone(),
                    observed_at: "2026-10-30T12:00:05Z".into(),
                    status: RuntimeStatusV1::Exited,
                    running: Some(false),
                    started_at: Some("2026-10-30T12:00:03Z".into()),
                    finished_at: Some("2026-10-30T12:00:05Z".into()),
                    exit_code: Some(0),
                    oom_killed: Some(false),
                    restart_count: Some(0),
                },
            })
        })
        .await?;
        ensure!(
            terminal_worker.state == WorkerStateV1::Terminal && !terminal_worker.quota_held,
            "worker must be centrally acknowledged Terminal with quota released"
        );
        boxed_execution_phase(|| execution.retire_observed_terminal_worker()).await?;
        ensure!(
            full.status().await?.slot_count() == 0
                && !full.has_local_slot(&worker_arm.operation_id)?,
            "ObservedTerminal retirement must free both native and local slots for the worker"
        );

        // Idempotent second call must succeed with zero extra retirements.
        boxed_execution_phase(|| execution.retire_observed_terminal_worker()).await?;
        let (after_worker_retire, _) = execution.load().await?;
        let retirements = after_worker_retire
            .broker_checkpoint_v5()
            .context("V5 checkpoint missing after worker retirement")?
            .retirements();
        ensure!(
            retirements.len() == 2
                && retirements.iter().all(|entry| {
                    entry.finalized().is_some()
                        && *entry.request().identity().reason()
                            == RetirementReasonV1::ObservedTerminal
                }),
            "both helper and worker must have Final ObservedTerminal retirements"
        );

        let pending_events = fixture.store.events(&crate::audit::EventQuery {
            kind: Some("broker.retirement.pending".into()),
            ..Default::default()
        })?;
        let final_events = fixture.store.events(&crate::audit::EventQuery {
            kind: Some("broker.retirement.final".into()),
            ..Default::default()
        })?;
        ensure!(
            pending_events.len() == 2 && final_events.len() == 2,
            "both helper and worker retirements must commit durable pending and final audit events"
        );

        // Crash recovery read must skip both finalized ObservedTerminal Arms completely.
        let recovery_snapshot = writer
            .stops()
            .recovery_status(operation)
            .await?
            .context("recovery snapshot missing")?;
        ensure!(
            !recovery_snapshot.stops().iter().any(|stop| {
                stop.arm().operation_id == helper_arm.operation_id
                    || stop.arm().operation_id == worker_arm.operation_id
            }) && recovery_snapshot
                .stops()
                .iter()
                .all(|stop| stop.observed_terminal())
                && recovery_snapshot.retirements().len() == 2,
            "recovery must omit finalized ObservedTerminal Arms so completed work never consumes recovery slots"
        );
        Ok(())
    }
    .await;
    native.finish().await;
    gateway.finish().await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_observed_terminal_retry_submits_and_finalizes_without_leaking_slot() -> Result<()>
{
    use crate::broker::retirement::RetirementReasonV1;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_gateway(&origin, true));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let context = context(&fixture, &origin).await?;
    let mut native = ProspectiveFixture::start(fixture.journal.scope().installation_id(), 1).await;
    let operation = fixture.intent.operation_id();
    let authority = fixture.registration.prospective()?.authority().clone();
    let full = native.client().await;
    let result = async {
        let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
        let executor = BatchExecutor::new(
            writer.clone(),
            ExecutionEnforcerV1::Full3(full.clone()),
            Arc::new(NativeHostClock::new()?),
        );
        let execution = Execution::open(&executor, operation, &context).await?;
        let (helper, helper_owned, import_helper_id, manifest_digest) =
            complete_import_and_prepare_verification_helper(&execution, &authority).await?;
        native.install_for_operation(helper_owned.handle.operation_id());

        let directive = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(
                &authority,
                helper_owned.clone(),
                Some((helper.policy(), helper.permission())),
            )
        })
        .await?;
        ensure!(matches!(directive, PrearmedStartDirective::EmitOnce(_)));
        drop(directive);
        let (_, after_claim) = execution.load().await?;
        let (helper_arm, helper_receipt) = after_claim
            .operations
            .iter()
            .find_map(|op| match op {
                Operation::Arm {
                    request,
                    response: Some(response),
                    ..
                } if matches!(
                    &request.subject,
                    ArmSubjectV1::Helper { helper_id, .. } if helper_id == &helper.policy().helper_id
                ) =>
                {
                    Some((request.clone(), response.receipt.clone()))
                }
                _ => None,
            })
            .context("acknowledged helper Arm missing")?;
        let (obs_ack, _) = boxed_execution_phase(|| {
            execution.rpc(Operation::HelperObservation {
                request: HelperObservationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: helper.policy().helper_id.clone(),
                    arm_receipt: helper_receipt,
                    observation: RuntimeObservationV1 {
                        inspection: helper_arm.inspection.clone(),
                        observed_at: "2026-10-30T12:00:02Z".into(),
                        status: RuntimeStatusV1::Exited,
                        running: Some(false),
                        started_at: Some("2026-10-30T12:00:00Z".into()),
                        finished_at: Some("2026-10-30T12:00:01Z".into()),
                        exit_code: Some(0),
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                    verification: Some(ImportVerificationReportV1 {
                        import_helper_id,
                        expected_manifest_digest: manifest_digest.clone(),
                        observed_manifest_digest: manifest_digest,
                    }),
                },
                response: None,
            })
        })
        .await?;
        ensure!(matches!(
            obs_ack,
            Operation::HelperObservation {
                response: Some(_),
                ..
            }
        ));

        // Fault injection (B1a): persist durable Pending ObservedTerminal WITHOUT
        // acknowledging the intention event or submitting RetireTerminal to guardian.
        let (job, _) = execution.load().await?;
        let arm_uuid = Uuid::parse_str(&helper_arm.operation_id)?;
        let retirement_id = Execution::observed_terminal_retirement_id(
            job.scope(),
            operation,
            arm_uuid,
            full.epoch(),
        );
        let witness = full
            .authorize_terminal_retirement(&helper_arm.operation_id, retirement_id)
            .await?;
        let (pending, _) = writer
            .begin_observed_terminal_retirement(operation, witness)
            .await?;
        ensure!(
            full.query_retirement(pending.identity()).await?.is_none()
                && full.status().await?.slot_count() == 1
                && full.has_local_slot(&helper_arm.operation_id)?,
            "guardian must have no Final receipt and still hold slot 1 before retry"
        );

        // Retry MUST complete intention ACK -> re-authorize -> RetireTerminal -> Final -> retire_local_slot!
        boxed_execution_phase(|| execution.retire_observed_terminal_arm(&helper_arm.operation_id))
            .await?;
        ensure!(
            full.status().await?.slot_count() == 0
                && !full.has_local_slot(&helper_arm.operation_id)?,
            "Pending ObservedTerminal retry must not silently leak the enforcer slot"
        );
        full.require_admission_ready()
            .await
            .context("EnforcerFullClientV3 must remain healthy after Pending ObservedTerminal retry")?;
        ensure!(
            full.query_retirement(pending.identity()).await?.is_some(),
            "guardian must hold durable Final receipt after Pending ObservedTerminal retry"
        );
        let (after_retry, _) = execution.load().await?;
        let retirements = after_retry
            .broker_checkpoint_v5()
            .context("V5 checkpoint missing")?
            .retirements();
        ensure!(
            retirements.len() == 1
                && retirements[0].finalized().is_some()
                && *retirements[0].request().identity().reason()
                    == RetirementReasonV1::ObservedTerminal
                && *retirements[0].request().identity().retirement_id() == retirement_id,
            "Pending ObservedTerminal retry must finalize the exact durable Pending entry"
        );
        Ok(())
    }
    .await;
    native.finish().await;
    gateway.finish().await?;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observed_terminal_retries_cleanly_after_guardian_latch_without_pending() -> Result<()> {
    use crate::broker::{enforcer::EnforcerError, retirement::RetirementReasonV1};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let fixture = BoundaryFixture::from(live_fixture_with_gateway(&origin, true));
    let posts = Arc::new(Posts::default());
    let gateway = Gateway::start(listener, &fixture, Arc::clone(&posts)).await?;
    let context = context(&fixture, &origin).await?;
    let mut native = ProspectiveFixture::start(fixture.journal.scope().installation_id(), 1).await;
    let operation = fixture.intent.operation_id();
    let authority = fixture.registration.prospective()?.authority().clone();
    let full = native.client().await;
    let result = async {
        let writer = WriterClient::start(fixture.journal.clone(), 16, Duration::from_secs(10))?;
        let executor = BatchExecutor::new(
            writer.clone(),
            ExecutionEnforcerV1::Full3(full.clone()),
            Arc::new(NativeHostClock::new()?),
        );
        let execution = Execution::open(&executor, operation, &context).await?;
        let (helper, helper_owned, import_helper_id, manifest_digest) =
            complete_import_and_prepare_verification_helper(&execution, &authority).await?;
        native.install_for_operation(helper_owned.handle.operation_id());

        let directive = boxed_execution_phase(|| {
            execution.arm_and_claim_bound(
                &authority,
                helper_owned.clone(),
                Some((helper.policy(), helper.permission())),
            )
        })
        .await?;
        ensure!(matches!(directive, PrearmedStartDirective::EmitOnce(_)));
        drop(directive);
        let (_, after_claim) = execution.load().await?;
        let (helper_arm, helper_receipt) = after_claim
            .operations
            .iter()
            .find_map(|op| match op {
                Operation::Arm {
                    request,
                    response: Some(response),
                    ..
                } if matches!(
                    &request.subject,
                    ArmSubjectV1::Helper { helper_id, .. } if helper_id == &helper.policy().helper_id
                ) =>
                {
                    Some((request.clone(), response.receipt.clone()))
                }
                _ => None,
            })
            .context("acknowledged helper Arm missing")?;
        let (obs_ack, _) = boxed_execution_phase(|| {
            execution.rpc(Operation::HelperObservation {
                request: HelperObservationV1 {
                    version: 1,
                    operation_id: Uuid::new_v4().to_string(),
                    helper_id: helper.policy().helper_id.clone(),
                    arm_receipt: helper_receipt,
                    observation: RuntimeObservationV1 {
                        inspection: helper_arm.inspection.clone(),
                        observed_at: "2026-10-30T12:00:02Z".into(),
                        status: RuntimeStatusV1::Exited,
                        running: Some(false),
                        started_at: Some("2026-10-30T12:00:00Z".into()),
                        finished_at: Some("2026-10-30T12:00:01Z".into()),
                        exit_code: Some(0),
                        oom_killed: Some(false),
                        restart_count: Some(0),
                    },
                    verification: Some(ImportVerificationReportV1 {
                        import_helper_id,
                        expected_manifest_digest: manifest_digest.clone(),
                        observed_manifest_digest: manifest_digest,
                    }),
                },
                response: None,
            })
        })
        .await?;
        ensure!(matches!(
            obs_ack,
            Operation::HelperObservation {
                response: Some(_),
                ..
            }
        ));

        // Fault injection (B1b): latch the guardian with the deterministic retirement_id
        // and simulate failure BEFORE Pending is written (witness dropped).
        let (job, _) = execution.load().await?;
        let arm_uuid = Uuid::parse_str(&helper_arm.operation_id)?;
        let retirement_id = Execution::observed_terminal_retirement_id(
            job.scope(),
            operation,
            arm_uuid,
            full.epoch(),
        );
        let dropped_witness = full
            .authorize_terminal_retirement(&helper_arm.operation_id, retirement_id)
            .await?;
        drop(dropped_witness);
        // Prove a random UUID would permanently Conflict against the latched guardian.
        let random_err = full
            .authorize_terminal_retirement(&helper_arm.operation_id, Uuid::new_v4())
            .await
            .err()
            .context("different random UUID must Conflict against latched guardian")?;
        ensure!(
            random_err == EnforcerError::Conflict,
            "expected Conflict for mismatched retirement_id, got {random_err:?}"
        );

        // Retry with retire_observed_terminal_arm derives the exact same deterministic
        // retirement_id, succeeds idempotently on the guardian, and frees slot 1.
        boxed_execution_phase(|| execution.retire_observed_terminal_arm(&helper_arm.operation_id))
            .await?;
        ensure!(
            full.status().await?.slot_count() == 0
                && !full.has_local_slot(&helper_arm.operation_id)?,
            "deterministic retirement_id retry must cleanly free the enforcer slot"
        );
        full.require_admission_ready()
            .await
            .context("EnforcerFullClientV3 must remain healthy after latched ObservedTerminal retry")?;
        let (after_retry, _) = execution.load().await?;
        let retirements = after_retry
            .broker_checkpoint_v5()
            .context("V5 checkpoint missing")?
            .retirements();
        ensure!(
            retirements.len() == 1
                && retirements[0].finalized().is_some()
                && *retirements[0].request().identity().reason()
                    == RetirementReasonV1::ObservedTerminal
                && *retirements[0].request().identity().retirement_id() == retirement_id,
            "retry must commit Final with the exact deterministic retirement_id"
        );
        Ok(())
    }
    .await;
    native.finish().await;
    gateway.finish().await?;
    result
}
