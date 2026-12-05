//! Private stdio of an owned, non-TTY worker. The original, prearmed engine
//! attach owns both pipes. The protocol may begin only after Running was
//! acknowledged for this exact container. No attach by name or new process.
use super::{Capture, ensure_prearmed_live};
use crate::{broker::enforcer::CancelGeneration, control::session_message::MAX_FRAME_BYTES};
use anyhow::{Context, Result, ensure};
use futures_util::future::{BoxFuture, FutureExt, poll_fn};
use std::{future::Future, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader},
    process::{ChildStdin, ChildStdout},
    sync::{oneshot, watch},
    time::{Instant, timeout_at},
};

pub(crate) trait ConversationOwner: Send + 'static {
    fn run<'a>(
        self: Box<Self>,
        pipes: &'a mut ConversationPipes,
        container_id: String,
        stop: watch::Receiver<bool>,
    ) -> BoxFuture<'a, ()>;
}

pub(crate) struct ConversationPipes {
    input: Box<dyn AsyncWrite + Unpin + Send>,
    output: BufReader<Box<dyn AsyncRead + Unpin + Send>>,
    read_bytes: u64,
}

impl ConversationPipes {
    pub(crate) fn new(
        input: impl AsyncWrite + Unpin + Send + 'static,
        output: impl AsyncRead + Unpin + Send + 'static,
    ) -> Self {
        Self {
            input: Box::new(input),
            output: BufReader::new(Box::new(output)),
            read_bytes: 0,
        }
    }

    /// A frame is complete only upon receiving LF within the inclusive bound.
    pub(crate) async fn read(&mut self, deadline: Instant) -> Result<String> {
        timeout_at(deadline, read_line(&mut self.output, &mut self.read_bytes))
            .await
            .context("conversation response deadline elapsed")?
    }

    /// The deterministic protocol has no unsolicited frames between turns.
    /// EOF or a peer protocol fault closes this channel even when the queue is empty.
    pub(crate) async fn idle_output(&mut self) -> Result<()> {
        ensure!(
            self.output.fill_buf().await?.is_empty(),
            "unexpected idle conversation response"
        );
        Ok(())
    }

    pub(crate) async fn write<F, Fut>(
        &mut self,
        frame: &str,
        fence: &WriteFence,
        lease_expires: Instant,
        io_expires: Instant,
        reauthorize: F,
    ) -> Result<Instant>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<Instant>>,
    {
        write_guarded(
            &mut self.input,
            frame,
            fence,
            lease_expires,
            io_expires,
            reauthorize,
        )
        .await
    }
}

pub(crate) struct WriteFence {
    pub(crate) cancel: CancelGeneration,
    pub(crate) generation: u64,
    pub(crate) stop: watch::Receiver<bool>,
}

impl WriteFence {
    pub(crate) fn check(&self) -> Result<()> {
        ensure_prearmed_live(&self.stop)?;
        ensure!(
            self.cancel.current() == self.generation,
            "conversation generation closed"
        );
        Ok(())
    }
}

async fn write_guarded<W: AsyncWrite + Unpin, F, Fut>(
    input: &mut W,
    frame: &str,
    fence: &WriteFence,
    mut lease_expires: Instant,
    io_expires: Instant,
    mut reauthorize: F,
) -> Result<Instant>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Instant>>,
{
    ensure!(
        frame.len() <= MAX_FRAME_BYTES
            && frame.ends_with('\n')
            && !frame[..frame.len() - 1].contains(['\n', '\r']),
        "invalid conversation frame"
    );
    let mut stop = fence.stop.clone();
    let initial_limit = lease_expires.min(io_expires);
    let write = async {
        let mut bytes = frame.as_bytes();
        while !bytes.is_empty() {
            let chunk = &bytes[..bytes.len().min(4096)];
            // poll_write is nonblocking. Order each individual submission with
            // cancellation; a ready partial write can never authorize replay.
            let ready = poll_fn(|cx| {
                use std::task::Poll;
                match fence.cancel.with_current_generation(fence.generation, || {
                    let stopped = fence.stop.borrow();
                    if *stopped
                        || fence.stop.has_changed().is_err()
                        || Instant::now() >= lease_expires.min(io_expires)
                    {
                        return Poll::Ready(Err(anyhow::anyhow!("conversation write fenced")));
                    }
                    Pin::new(&mut *input)
                        .poll_write(cx, chunk)
                        .map_err(anyhow::Error::from)
                }) {
                    Ok(poll) => poll,
                    Err(error) => Poll::Ready(Err(error.into())),
                }
            })
            .now_or_never();
            let Some(n) = ready else {
                // A previously blocked syscall cannot resume on an old central
                // grant. Poll the pipe only after revalidating the same intent.
                let next_deadline = timeout_at(lease_expires.min(io_expires), async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    reauthorize().await
                })
                .await??;
                lease_expires = lease_expires.min(next_deadline);
                continue;
            };
            let n = n?;
            ensure!(n > 0, "conversation input closed");
            bytes = &bytes[n..];
        }
        Ok(lease_expires)
    };
    tokio::select! {
        biased;
        _ = stop.wait_for(|requested| *requested) => anyhow::bail!("conversation stop notified"),
        result = timeout_at(initial_limit, write) => result.context("conversation write timed out")?,
    }
}

async fn read_line<R: AsyncBufRead + Unpin>(output: &mut R, count: &mut u64) -> Result<String> {
    let mut bytes = Vec::new();
    loop {
        let available = output.fill_buf().await?;
        ensure!(
            !available.is_empty(),
            "conversation stream ended before delimiter"
        );
        let delimiter = available.iter().position(|byte| *byte == b'\n');
        let n = delimiter.map_or(available.len(), |at| at + 1);
        ensure!(
            bytes.len() + n <= MAX_FRAME_BYTES,
            "conversation frame exceeds its bound"
        );
        bytes.extend_from_slice(&available[..n]);
        output.consume(n);
        *count = count.saturating_add(n as u64);
        if delimiter.is_some() {
            return String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("invalid protocol text"));
        }
    }
}

pub(super) async fn supervise(
    owner: Box<dyn ConversationOwner>,
    input: ChildStdin,
    output: ChildStdout,
    container_id: String,
    stop: watch::Receiver<bool>,
    running: oneshot::Receiver<()>,
) -> Result<Capture> {
    let mut pipes = ConversationPipes::new(input, output);
    if running.await.is_ok() {
        owner.run(&mut pipes, container_id, stop).await;
    }
    // Drain without retaining raw client data. Keeping the original stdin
    // descriptor until process exit leaves termination under the enforcer.
    let remaining = tokio::io::copy(&mut pipes.output, &mut tokio::io::sink()).await?;
    let total_bytes = pipes.read_bytes.saturating_add(remaining);
    Ok(Capture {
        bytes: Vec::new(),
        total_bytes,
        truncated: total_bytes != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn gate() -> (watch::Sender<bool>, WriteFence) {
        let (sender, stop) = watch::channel(false);
        (
            sender,
            WriteFence {
                cancel: CancelGeneration::new(),
                generation: 0,
                stop,
            },
        )
    }

    #[tokio::test]
    async fn stop_before_write_submits_no_byte() {
        let (sender, gate) = gate();
        sender.send_replace(true);
        let mut bytes = Vec::new();
        assert!(
            write_guarded(
                &mut bytes,
                "test\n",
                &gate,
                Instant::now() + Duration::from_secs(2),
                Instant::now() + Duration::from_secs(2),
                || async { Ok(Instant::now() + Duration::from_secs(2)) }
            )
            .await
            .is_err()
        );
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn stop_during_backpressure_leaves_an_incomplete_frame() {
        let (sender, fence) = gate();
        let (mut writer, mut observer) = tokio::io::duplex(4);
        let task = tokio::spawn(async move {
            write_guarded(
                &mut writer,
                "12345678\n",
                &fence,
                Instant::now() + Duration::from_secs(3),
                Instant::now() + Duration::from_secs(3),
                || async { Ok(Instant::now() + Duration::from_secs(3)) },
            )
            .await
        });
        let mut prefix = [0; 4];
        observer.read_exact(&mut prefix).await.unwrap();
        sender.send_replace(true);
        assert!(task.await.unwrap().is_err());
        assert_eq!(prefix, b"1234"[..]);
        let mut tail = Vec::new();
        observer.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
    }

    #[tokio::test]
    async fn rights_or_audit_loss_while_blocked_prevents_further_bytes() {
        let (_sender, fence) = gate();
        let (mut writer, mut observed) = tokio::io::duplex(3);
        assert!(
            write_guarded(
                &mut writer,
                "abcdef\n",
                &fence,
                Instant::now() + Duration::from_secs(2),
                Instant::now() + Duration::from_secs(2),
                || async { anyhow::bail!("authority withdrawn") }
            )
            .await
            .is_err()
        );
        drop(writer);
        let mut bytes = Vec::new();
        observed.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"abc");
    }

    #[tokio::test]
    async fn response_limit_includes_lf_and_incomplete_eof_is_refused() {
        let mut valid = vec![b'x'; MAX_FRAME_BYTES - 1];
        valid.push(b'\n');
        assert_eq!(
            read_line(&mut valid.as_slice(), &mut 0)
                .await
                .unwrap()
                .len(),
            MAX_FRAME_BYTES
        );
        valid.insert(0, b'x');
        assert!(read_line(&mut valid.as_slice(), &mut 0).await.is_err());
        let mut partial: &[u8] = b"partial";
        assert!(read_line(&mut partial, &mut 0).await.is_err());
    }
}
