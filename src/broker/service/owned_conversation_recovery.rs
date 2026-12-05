//! Read a bounded page of the durable job index and visit only attempts with
//! a local conversation journal. This observer is independent of STOP polling
//! and terminal settlement. It never requests start or a workspace.
use super::*;

struct Scan {
    after: Option<Uuid>,
    admission: jobs::BackgroundYield,
    last_diagnostic: Option<tokio::time::Instant>,
}

impl Scan {
    fn new() -> Self {
        Self {
            after: None,
            admission: jobs::BackgroundYield::new(),
            last_diagnostic: None,
        }
    }

    fn report_error(&mut self, service: &Service, profile: &str, operation: Uuid) {
        let now = tokio::time::Instant::now();
        if self
            .last_diagnostic
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(60))
        {
            self.last_diagnostic = Some(now);
            write_bounded_broker_diagnostic(&json!({
                "version": 1,
                "component": "broker",
                "event": "owned_conversation_reconciliation_pending",
                "profile": service.profile_label(profile),
                "operation_id": operation,
            }));
        }
    }
}

impl Service {
    pub(super) async fn conversation_recovery_loop(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let Some(channels) = self.registry.owned_executions.get() else {
            return;
        };
        let mut scans: BTreeMap<String, Scan> = BTreeMap::new();
        loop {
            let pass = async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                // An admission fence never grants a start. Reconciliation has
                // only the previous link and stored observations. A service
                // explicitly opened for recovery alone has no owned channel.
                if self.recovery_only()
                    || self.stopping.load(Ordering::SeqCst)
                    || self
                        .full_enforcer()
                        .ok()
                        .and_then(ExecutionEnforcerV1::full3)
                        .is_none()
                {
                    return;
                }
                let root = self.root.clone();
                let Ok(Some(index)) = self
                    .filesystem(move || root.persistent_child("owned-conversations", false))
                    .await
                else {
                    return;
                };
                for (id, owned) in channels {
                    if self.recovery_only() || self.stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(jobs) = self.profile_jobs(id) else {
                        continue;
                    };
                    let Ok(profile) = self.registry.profile(id).cloned() else {
                        continue;
                    };
                    let Ok(scope) =
                        crate::broker::service::profile_journal_scope(&self.registry, &profile)
                    else {
                        continue;
                    };
                    // Reopen only an existing Full writer, never initialize a
                    // fresh history in response to a journal discovery.
                    let Ok(capabilities) = self.profile_writers(id, &scope, false).await else {
                        continue;
                    };
                    let Some(writer) = capabilities.full() else {
                        continue;
                    };
                    let scan = scans.entry(id.clone()).or_insert_with(Scan::new);
                    if !scan.admission.admit(writer.outstanding() > 0) {
                        continue;
                    }
                    let Ok(page) = writer.list(scan.after, 4).await else {
                        continue;
                    };
                    scan.after = page.next_after();
                    for entry in page.entries() {
                        let operation = entry.operation_id();
                        let root = index.clone();
                        let Ok(true) = self
                            .filesystem(move || {
                                Ok(root
                                    .persistent_child(&operation.to_string(), false)?
                                    .is_some())
                            })
                            .await
                        else {
                            continue;
                        };
                        let Ok(Some(durable)) = writer.load(operation).await else {
                            continue;
                        };
                        if durable
                            .intent()
                            .native_launch()
                            .is_none_or(|launch| launch.conversation.is_none())
                        {
                            continue;
                        }
                        if jobs::require_profile(&durable, &profile).is_err() {
                            continue;
                        }
                        let Ok(job) = jobs.job(operation) else {
                            continue;
                        };
                        let generation = job.cancel.current();
                        let Ok(context) = self
                            .context_from(
                                ContextAuthority::Owned(Arc::clone(owned)),
                                profile.clone(),
                                &job,
                                generation,
                                None,
                            )
                            .await
                        else {
                            continue;
                        };
                        if let Ok(executor) = self.executor(writer.clone())
                            && executor
                                .settle_lost_conversation(&durable, &context)
                                .await
                                .is_err()
                        {
                            scan.report_error(&self, id, operation);
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                changed = shutdown.changed() => if changed.is_err() || *shutdown.borrow() {return},
                _ = pass => (),
            }
        }
    }
}
