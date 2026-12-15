//! Shared ownership of the gateway's HTTP surfaces and recovery-auth epoch.
//!
//! The caller owns an asynchronous cleanup supervisor. Dropping the caller
//! retires authentication synchronously and asks that supervisor to stop both
//! acceptors. The supervisor retains the serving futures and blocking-usage
//! drain until they finish; dropping a caller never aborts a serving sibling.
use crate::api::{GatewayControlRecoveryRetirementV2, GatewayHumanRetirement};
use crate::http_listener_bounds::{
    ConnectionAdmission, ListenerBounds, serve_connection, serve_tls_connection,
};
use crate::tls::ServerIdentity;
use anyhow::{Context, Result};
use axum::Router;
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::{JoinHandle, JoinSet},
};

type ServingOwner = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
const HTTP_GRACE_PERIOD: Duration = Duration::from_secs(5);

/// Create this immediately after constructing GatewayState, before fallible
/// builders, signal installation or listener setup. It is deliberately not Clone.
pub struct GatewayServer {
    retirement: Arc<GatewayControlRecoveryRetirementV2>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<Result<()>>>,
    human: Option<Arc<GatewayHumanRetirement>>,
    handoff: Option<oneshot::Sender<ServingOwner>>,
}

impl GatewayServer {
    pub fn new(retirement: GatewayControlRecoveryRetirementV2) -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            retirement: Arc::new(retirement),
            stop,
            task: None,
            human: None,
            handoff: None,
        }
    }

    /// Reserve the genuine cleanup supervisor before any fallible builder or
    /// listener. No runtime means a fallible refusal before task transfer.
    pub fn new_owned(
        retirement: GatewayControlRecoveryRetirementV2,
        mut human: GatewayHumanRetirement,
    ) -> Result<Self> {
        let runtime =
            tokio::runtime::Handle::try_current().context("human cleanup runtime unavailable")?;
        let stores = human.take_stores_for_drain();
        let retirement = Arc::new(retirement);
        let human = Arc::new(human);
        let (stop, _) = watch::channel(false);
        let (handoff, receiver) = oneshot::channel::<ServingOwner>();
        let cleanup_human = human.clone();
        let cleanup_retirement = retirement.clone();
        let cleanup_stop = stop.clone();
        let task = runtime.spawn(async move {
            let serving = match receiver.await {
                Ok(serve) => std::panic::AssertUnwindSafe(serve).catch_unwind().await,
                Err(_) => Ok(Err(anyhow::anyhow!("gateway startup was cancelled"))),
            };
            cleanup_human.retire();
            cleanup_retirement.retire();
            cleanup_stop.send_replace(true);
            wait_for_usage_drain(&cleanup_retirement).await;
            let drained = cleanup_human.drain().await;
            // SQLite can perform file I/O when its last Store reference drops.
            let released = tokio::task::spawn_blocking(move || {
                drop(stores);
                drop(cleanup_human);
            })
            .await
            .context("tenant store cleanup task did not finish");
            let served = serving.unwrap_or_else(|payload| std::panic::resume_unwind(payload));
            let result = match (served, drained) {
                (Err(primary), Err(error)) => {
                    Err(primary.context(format!("human source drain not established: {error:#}")))
                }
                (Ok(()), Err(error)) => Err(error.context("human source drain not established")),
                (result, Ok(())) => result,
            };
            result.and(released)
        });
        Ok(Self {
            retirement,
            stop,
            task: Some(task),
            human: Some(human),
            handoff: Some(handoff),
        })
    }

    /// Bind all configured surfaces before polling any server. A successful
    /// return means both serving futures AND genuine recovery usages drained.
    /// There is no HTTP timeout standing in for the latter condition.
    pub async fn serve(
        self,
        public: (SocketAddr, Router),
        control: Option<(SocketAddr, Router)>,
        shutdown: impl Future<Output = ()> + Send + 'static,
        on_bound: impl FnOnce(SocketAddr, Option<SocketAddr>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.serve_with_tls(public, control, None, shutdown, on_bound)
            .await
    }

    pub async fn serve_with_tls(
        self,
        public: (SocketAddr, Router),
        control: Option<(SocketAddr, Router)>,
        public_tls: Option<ServerIdentity>,
        shutdown: impl Future<Output = ()> + Send + 'static,
        on_bound: impl FnOnce(SocketAddr, Option<SocketAddr>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.serve_with_tls_and_interconnect(
            public,
            control,
            None,
            public_tls,
            shutdown,
            move |public_addr, control_addr, _| on_bound(public_addr, control_addr),
        )
        .await
    }

    pub async fn serve_with_tls_and_interconnect(
        self,
        public: (SocketAddr, Router),
        control: Option<(SocketAddr, Router)>,
        interconnect: Option<(SocketAddr, Router, ServerIdentity)>,
        public_tls: Option<ServerIdentity>,
        shutdown: impl Future<Output = ()> + Send + 'static,
        on_bound: impl FnOnce(SocketAddr, Option<SocketAddr>, Option<SocketAddr>) -> Result<()>
        + Send
        + 'static,
    ) -> Result<()> {
        // Proposed compatibility values, not a measured resource guarantee.
        // Maintainers can select public/control policies independently through
        // serve_with_listener_bounds without changing any authentication owner.
        let public_bounds =
            ListenerBounds::new(256, Duration::from_secs(5))?.with_max_pending_headers(64)?;
        let control_bounds =
            ListenerBounds::new(128, Duration::from_secs(5))?.with_max_pending_headers(64)?;
        let interconnect_bounds =
            ListenerBounds::new(128, Duration::from_secs(5))?.with_max_pending_headers(64)?;
        self.serve_with_listener_bounds_tls_and_interconnect(
            (public.0, public.1, public_bounds),
            control.map(|(address, router)| (address, router, control_bounds)),
            interconnect.map(|(address, router, tls)| (address, router, interconnect_bounds, tls)),
            public_tls,
            shutdown,
            on_bound,
        )
        .await
    }

    pub async fn serve_with_listener_bounds(
        self,
        public: (SocketAddr, Router, ListenerBounds),
        control: Option<(SocketAddr, Router, ListenerBounds)>,
        shutdown: impl Future<Output = ()> + Send + 'static,
        on_bound: impl FnOnce(SocketAddr, Option<SocketAddr>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.serve_with_listener_bounds_and_tls(public, control, None, shutdown, on_bound)
            .await
    }

    pub async fn serve_with_listener_bounds_and_tls(
        self,
        public: (SocketAddr, Router, ListenerBounds),
        control: Option<(SocketAddr, Router, ListenerBounds)>,
        public_tls: Option<ServerIdentity>,
        shutdown: impl Future<Output = ()> + Send + 'static,
        on_bound: impl FnOnce(SocketAddr, Option<SocketAddr>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.serve_with_listener_bounds_tls_and_interconnect(
            public,
            control,
            None,
            public_tls,
            shutdown,
            move |public_addr, control_addr, _| on_bound(public_addr, control_addr),
        )
        .await
    }

    pub async fn serve_with_listener_bounds_tls_and_interconnect(
        mut self,
        public: (SocketAddr, Router, ListenerBounds),
        control: Option<(SocketAddr, Router, ListenerBounds)>,
        interconnect: Option<(SocketAddr, Router, ListenerBounds, ServerIdentity)>,
        public_tls: Option<ServerIdentity>,
        shutdown: impl Future<Output = ()> + Send + 'static,
        on_bound: impl FnOnce(SocketAddr, Option<SocketAddr>, Option<SocketAddr>) -> Result<()>
        + Send
        + 'static,
    ) -> Result<()> {
        let retirement = Arc::clone(&self.retirement);
        let stop = self.stop.clone();
        let human = self.human.clone();
        let serving: ServingOwner = Box::pin(async move {
            let mut bound = BoundOwners {
                retirement,
                stop,
                owners: FuturesUnordered::new(),
                human,
            };
            let result = async {
                let public_address = bound.bind_with_tls(public, public_tls).await?;
                let control_address = match control {
                    Some(surface) => Some(bound.bind_with_tls(surface, None).await?),
                    None => None,
                };
                let interconnect_address = match interconnect {
                    Some((addr, router, bounds, tls)) => {
                        anyhow::ensure!(
                            tls.requires_client_auth(),
                            "interconnect listener requires strict mTLS client authentication"
                        );
                        Some(
                            bound
                                .bind_with_tls((addr, router, bounds), Some(tls))
                                .await?,
                        )
                    }
                    None => None,
                };
                anyhow::ensure!(!*bound.stop.borrow(), "gateway startup was cancelled");
                on_bound(public_address, control_address, interconnect_address)?;
                supervise_owners(
                    std::mem::take(&mut bound.owners),
                    shutdown,
                    Arc::clone(&bound.retirement),
                    bound.stop.clone(),
                    bound.human.clone(),
                )
                .await
            }
            .await;
            // Covers bind/on_bound errors, as well as normal server completion.
            // Retire before dropping listeners that were never polled/served.
            bound.retire_and_stop();
            bound.owners.clear();
            wait_for_usage_drain(&bound.retirement).await;
            result
        });
        if let Some(handoff) = self.handoff.take() {
            handoff
                .send(serving)
                .map_err(|_| anyhow::anyhow!("gateway cleanup owner unavailable"))?;
        } else {
            self.task = Some(tokio::spawn(serving));
        }
        self.task
            .as_mut()
            .context("gateway serving owner is unavailable")?
            .await
            .context("gateway serving owner stopped unexpectedly")?
    }
}

impl Drop for GatewayServer {
    fn drop(&mut self) {
        if let Some(human) = &self.human {
            human.retire();
        }
        self.retirement.retire();
        self.stop.send_replace(true);
        // Do not abort the supervisor: it owns the remaining graceful shutdown
        // and waits for the actual blocking leases before releasing its owner.
        // Tokio runtime/process termination is outside this in-process contract.
    }
}

struct BoundOwners {
    retirement: Arc<GatewayControlRecoveryRetirementV2>,
    stop: watch::Sender<bool>,
    owners: FuturesUnordered<ServingOwner>,
    human: Option<Arc<GatewayHumanRetirement>>,
}

impl BoundOwners {
    fn retire_and_stop(&self) {
        if let Some(human) = &self.human {
            human.retire();
        }
        self.retirement.retire();
        self.stop.send_replace(true);
    }

    async fn bind_with_tls(
        &mut self,
        (address, router, bounds): (SocketAddr, Router, ListenerBounds),
        tls: Option<ServerIdentity>,
    ) -> Result<SocketAddr> {
        let stopped = wait_for_stop(self.stop.subscribe());
        tokio::pin!(stopped);
        let listener = tokio::select! {
            biased;
            _ = &mut stopped => anyhow::bail!("gateway startup was cancelled"),
            listener = TcpListener::bind(address) => listener.context("gateway listener bind failed")?,
        };
        let address = listener.local_addr()?;
        self.owners.push(http_owner_with_tls(
            listener,
            router,
            self.stop.clone(),
            Arc::clone(&self.retirement),
            self.human.clone(),
            bounds,
            tls,
        ));
        Ok(address)
    }
}

impl Drop for BoundOwners {
    fn drop(&mut self) {
        // Also runs before owned listener futures are dropped during unwinding.
        self.retire_and_stop();
    }
}

async fn wait_for_stop(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

fn http_owner_with_tls(
    listener: TcpListener,
    router: Router,
    stop: watch::Sender<bool>,
    retirement: Arc<GatewayControlRecoveryRetirementV2>,
    human: Option<Arc<GatewayHumanRetirement>>,
    bounds: ListenerBounds,
    tls: Option<ServerIdentity>,
) -> ServingOwner {
    http_owner_bounded_inner(
        listener,
        router,
        stop,
        retirement,
        human,
        bounds,
        tls,
        #[cfg(test)]
        None,
    )
}

// Keep the existing ownership-order test seam and its callback unchanged.
#[cfg(test)]
fn http_owner_inner(
    listener: TcpListener,
    router: Router,
    stop: watch::Sender<bool>,
    retirement: Arc<GatewayControlRecoveryRetirementV2>,
    human: Option<Arc<GatewayHumanRetirement>>,
    before_error_stop: Option<Box<dyn FnOnce() + Send>>,
) -> ServingOwner {
    http_owner_bounded_inner(
        listener,
        router,
        stop,
        retirement,
        human,
        ListenerBounds::new(128, Duration::from_secs(15)).unwrap(),
        None,
        before_error_stop,
    )
}

#[allow(clippy::too_many_arguments)]
fn http_owner_bounded_inner(
    mut listener: TcpListener,
    router: Router,
    stop: watch::Sender<bool>,
    retirement: Arc<GatewayControlRecoveryRetirementV2>,
    human: Option<Arc<GatewayHumanRetirement>>,
    bounds: ListenerBounds,
    tls: Option<ServerIdentity>,
    #[cfg(test)] mut before_error_stop: Option<Box<dyn FnOnce() + Send>>,
) -> ServingOwner {
    let acceptor = tls.map(|id| id.acceptor());
    async move {
        let mut connections = JoinSet::new();
        let admission = ConnectionAdmission::new(bounds);
        let stopped = wait_for_stop(stop.subscribe());
        tokio::pin!(stopped);
        let mut failure = loop {
            let accepted = tokio::select! {
                biased;
                _ = &mut stopped => break None,
                result = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = result {
                        // Retire before starting this owner's error cleanup,
                        // and before its sibling can be asked to drain.
                        if let Some(human)=&human {human.retire();}
                        retirement.retire();
                        #[cfg(test)]
                        if let Some(observe)=before_error_stop.take() {observe();}
                        stop.send_replace(true);
                        break Some(anyhow::Error::new(error).context("gateway connection owner failed"));
                    }
                    continue;
                }
                // Reuse Axum's accept retry policy, including its existing
                // one-second retry for resource errors; no new retry deadline.
                accepted = admission.accept(&mut listener) => match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        if let Some(human)=&human {human.retire();}
                        retirement.retire();
                        #[cfg(test)]
                        if let Some(observe)=before_error_stop.take() {observe();}
                        stop.send_replace(true);
                        break Some(anyhow::Error::new(error).context("gateway listener admission failed"));
                    }
                },
            };
            if let Some(acceptor) = &acceptor {
                connections.spawn(serve_tls_connection(
                    accepted,
                    acceptor.clone(),
                    router.clone(),
                    stop.subscribe(),
                ));
            } else {
                connections.spawn(serve_connection(accepted, router.clone(), stop.subscribe()));
            }
        };
        // Stop accepting before graceful drain; both sibling owners receive
        // the same stop only after the shared epoch has been retired.
        drop(listener);
        let graceful = async {
            while let Some(result) = connections.join_next().await {
                if let Err(error) = result
                    && failure.is_none()
                {
                    failure = Some(
                        anyhow::Error::new(error).context("gateway connection owner failed"),
                    );
                }
            }
        };
        if tokio::time::timeout(HTTP_GRACE_PERIOD, graceful).await.is_err() {
            crate::observability::log_service_event(
                crate::observability::SERVICE_GATEWAY,
                "warn",
                "service.drain_timeout",
                &[(
                    "drain_timeout_s",
                    serde_json::json!(HTTP_GRACE_PERIOD.as_secs()),
                )],
            );
            connections.abort_all();
            // Abort is a request; await every owned task to prove its I/O and
            // stream bodies have actually been dropped before returning.
            while let Some(result) = connections.join_next().await {
                // Only cancellations after this owner's own abort_all are
                // expected. A panic remains an internal failure in this phase.
                if let Err(error) = result
                    && !error.is_cancelled()
                    && failure.is_none()
                {
                    failure = Some(
                        anyhow::Error::new(error).context("gateway connection owner failed"),
                    );
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
    .boxed()
}

async fn supervise_owners(
    mut owners: FuturesUnordered<ServingOwner>,
    shutdown: impl Future<Output = ()> + Send,
    retirement: Arc<GatewayControlRecoveryRetirementV2>,
    stop: watch::Sender<bool>,
    human: Option<Arc<GatewayHumanRetirement>>,
) -> Result<()> {
    tokio::pin!(shutdown);
    let caller_stop = wait_for_stop(stop.subscribe());
    tokio::pin!(caller_stop);
    let first = tokio::select! {
        _ = &mut shutdown => None,
        _ = &mut caller_stop => None,
        result = owners.next() => result,
    };
    // This order is essential: no sibling future is cancelled or gracefully
    // drained while its epoch can still issue a new usage lease.
    retirement.retire();
    if let Some(human) = &human {
        human.retire();
    }
    stop.send_replace(true);
    let mut failure = first.and_then(Result::err);
    while let Some(result) = owners.next().await {
        if let Err(error) = result
            && failure.is_none()
        {
            failure = Some(error);
        }
    }
    wait_for_usage_drain(&retirement).await;
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn wait_for_usage_drain(retirement: &GatewayControlRecoveryRetirementV2) {
    while !retirement.drained() {
        // A scheduling cadence, not a completion deadline or permission expiry.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[cfg(test)]
#[path = "gateway_server_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "gateway_server_owned_tests.rs"]
mod owned_tests;
