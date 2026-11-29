//! The dedicated SQL session retained by a MySQL owned source.
use super::driver_error;
use anyhow::{Context, Result};
use mysql_async::{Conn, prelude::Queryable};
use std::time::Duration;

/// Upper bound for closing a session that the Store no longer retains.
pub(super) const CLOSE_BOUND: Duration = Duration::from_secs(2);

/// Owns one driver connection. On drop, including the drop of a cancelled
/// operation, it sends `COM_QUIT` within [`CLOSE_BOUND`] and then closes the
/// socket. The driver's own drop path would first drain pending results and
/// roll back without any deadline, keeping the server session and its named
/// lock alive for as long as the server takes to answer. The server rolls back
/// an open transaction and releases the session's named locks when the
/// session ends.
pub(super) struct DedicatedSession(Option<Conn>);

impl DedicatedSession {
    /// Adopt a connection without changing its session settings.
    pub(super) fn adopt(conn: Conn) -> Self {
        Self(Some(conn))
    }

    /// Bound the server-side lock waits of an owned session. A statement that
    /// waits on an outside row or metadata lock then fails within `seconds`,
    /// and a cancelled statement cannot keep the session, and the source lock,
    /// alive beyond that wait once the client socket is closed.
    pub(super) async fn owned(conn: Conn, seconds: u64) -> Result<Self> {
        let mut session = Self::adopt(conn);
        session
            .conn()?
            .exec_drop(
                "SET SESSION innodb_lock_wait_timeout = ?, lock_wait_timeout = ?",
                (seconds, seconds),
            )
            .await
            .map_err(driver_error)
            .context("MySQL owned session wait bounds are unavailable")?;
        Ok(session)
    }

    /// The connection is taken out only by `Drop`.
    pub(super) fn conn(&mut self) -> Result<&mut Conn> {
        self.0
            .as_mut()
            .context("MySQL owned session is already closed")
    }
}

impl Drop for DedicatedSession {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            close_within_bound(conn);
        }
    }
}

/// `Conn::disconnect` marks the connection closed before writing `COM_QUIT`.
/// When the bound elapses, dropping its future drops the stream without a
/// second cleanup. Without a runtime, the stream is dropped here.
fn close_within_bound(conn: Conn) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = tokio::time::timeout(CLOSE_BOUND, conn.disconnect()).await;
        });
    }
}
