use futures_util::{
    FutureExt, Stream, StreamExt,
    future::{BoxFuture, Shared},
    stream::unfold,
};
use std::time::Duration;
use tokio::sync::mpsc;

pub(super) type SessionEnd = Shared<BoxFuture<'static, ()>>;

pub(super) fn session_end(
    remaining: Duration,
    revoked: impl Future<Output = ()> + Send + 'static,
) -> SessionEnd {
    let limit = tokio::time::timeout(remaining, revoked);
    async move {
        if !remaining.is_zero() {
            let _ = limit.await;
        }
    }
    .boxed()
    .shared()
}

pub(super) fn buffered<T>(rx: mpsc::Receiver<T>, end: SessionEnd) -> impl Stream<Item = T> {
    unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
    .take_until(end)
}

#[tokio::test]
async fn revocation_also_cuts_off_the_buffered_response() {
    let (close, signal) = tokio::sync::oneshot::channel();
    let end = session_end(Duration::from_secs(60), async {
        let _ = signal.await;
    });
    let (tx, rx) = mpsc::channel(2);
    let response = buffered(rx, end.clone());
    tokio::pin!(response);
    tx.send(1).await.unwrap();
    tx.send(2).await.unwrap();
    assert_eq!(response.next().await, Some(1));
    close.send(()).unwrap();
    end.await;
    assert_eq!(response.next().await, None);
}

#[tokio::test]
async fn an_idle_session_expires_without_any_traffic_or_revocation() {
    let end = session_end(Duration::from_millis(5), std::future::pending());
    let (producer, consumer) = (end.clone(), end);
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(producer, consumer);
    })
    .await
    .expect("both ends must wake at session expiry");
}

#[tokio::test]
async fn an_expired_session_wins_over_ready_data_without_a_broadcast() {
    let end = session_end(Duration::ZERO, std::future::pending());
    let (tx, rx) = mpsc::channel(1);
    tx.send(1).await.unwrap();
    let response = buffered(rx, end);
    tokio::pin!(response);
    assert_eq!(response.next().await, None);
}
