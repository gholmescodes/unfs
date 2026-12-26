use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Instant;

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

#[derive(Debug)]
struct Entry {
    outbound: String,
    protocol: &'static str,
    opened: Instant,
    received: AtomicU64,
    sent: AtomicU64,
}

#[derive(Debug, Default)]
struct Shared {
    next_id: AtomicU64,
    aborted: AtomicU64,
    active: Mutex<BTreeMap<u64, Arc<Entry>>>,
}

impl Shared {
    fn active(&self) -> MutexGuard<'_, BTreeMap<u64, Arc<Entry>>> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Keeps count of open connections and what they transfer. Destinations are
/// deliberately not recorded.
#[derive(Debug, Clone, Default)]
pub struct ConnectionTracker(Arc<Shared>);

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionInfo {
    pub id: u64,
    pub outbound: String,
    pub protocol: &'static str,
    pub age_ms: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrackerStats {
    pub opened: u64,
    /// Connections cut because policy changed or the engine stopped.
    pub aborted: u64,
    pub active: Vec<ConnectionInfo>,
}

/// Marks a connection as open until dropped.
#[derive(Debug)]
pub struct TrackingGuard {
    id: u64,
    entry: Arc<Entry>,
    shared: Arc<Shared>,
}

impl TrackingGuard {
    pub fn record_abort(&self) {
        self.shared.aborted.fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for TrackingGuard {
    fn drop(&mut self) {
        self.shared.active().remove(&self.id);
    }
}

impl ConnectionTracker {
    pub fn register(&self, outbound: String, protocol: &'static str) -> TrackingGuard {
        let id = self.0.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(Entry {
            outbound,
            protocol,
            opened: Instant::now(),
            received: AtomicU64::new(0),
            sent: AtomicU64::new(0),
        });
        self.0.active().insert(id, entry.clone());
        TrackingGuard {
            id,
            entry,
            shared: self.0.clone(),
        }
    }

    pub fn active_count(&self) -> usize {
        self.0.active().len()
    }

    pub fn stats(&self) -> TrackerStats {
        TrackerStats {
            opened: self.0.next_id.load(Ordering::Relaxed),
            aborted: self.0.aborted.load(Ordering::Relaxed),
            active: self
                .0
                .active()
                .iter()
                .map(|(&id, entry)| ConnectionInfo {
                    id,
                    outbound: entry.outbound.clone(),
                    protocol: entry.protocol,
                    age_ms: entry.opened.elapsed().as_millis() as u64,
                    bytes_received: entry.received.load(Ordering::Relaxed),
                    bytes_sent: entry.sent.load(Ordering::Relaxed),
                })
                .collect(),
        }
    }
}

/// A stream that is counted while open and closes as soon as `cancel` fires,
/// even if the holder is idle in a read.
#[derive(Debug)]
pub struct TrackedStream<S> {
    /// `None` once aborted; dropping the stream closes the socket.
    inner: Option<S>,
    guard: TrackingGuard,
    // Reads and writes may be polled from different tasks, and each future
    // remembers only one waker, so each direction needs its own.
    read_cancel: Pin<Box<WaitForCancellationFutureOwned>>,
    write_cancel: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<S> TrackedStream<S> {
    pub fn new(inner: S, guard: TrackingGuard, cancel: &CancellationToken) -> Self {
        Self {
            inner: Some(inner),
            guard,
            read_cancel: Box::pin(cancel.clone().cancelled_owned()),
            write_cancel: Box::pin(cancel.clone().cancelled_owned()),
        }
    }

    fn live(&mut self, cancelled: bool) -> io::Result<&mut S> {
        if cancelled && self.inner.take().is_some() {
            self.guard.record_abort();
        }
        self.inner.as_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by the network engine",
            )
        })
    }

    fn for_read(&mut self, cx: &mut Context<'_>) -> io::Result<&mut S> {
        let cancelled = self.inner.is_some() && self.read_cancel.as_mut().poll(cx).is_ready();
        self.live(cancelled)
    }

    fn for_write(&mut self, cx: &mut Context<'_>) -> io::Result<&mut S> {
        let cancelled = self.inner.is_some() && self.write_cancel.as_mut().poll(cx).is_ready();
        self.live(cancelled)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(this.for_read(cx)?).poll_read(cx, buf);
        let read = buf.filled().len().saturating_sub(before) as u64;
        this.guard.entry.received.fetch_add(read, Ordering::Relaxed);
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(this.for_write(cx)?).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &result {
            this.guard
                .entry
                .sent
                .fetch_add(*written as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().for_write(cx)?).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().for_write(cx)?).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counts_bytes_and_forgets_closed_connections() {
        let tracker = ConnectionTracker::default();
        let (local, mut remote) = tokio::io::duplex(64);
        let guard = tracker.register("direct".into(), "tcp");
        let mut stream = TrackedStream::new(local, guard, &CancellationToken::new());
        stream.write_all(b"hello").await.unwrap();
        remote.write_all(b"abc").await.unwrap();
        stream.read_exact(&mut [0; 3]).await.unwrap();

        let info = &tracker.stats().active[0];
        assert_eq!((info.bytes_sent, info.bytes_received), (5, 3));
        drop(stream);
        assert_eq!(tracker.active_count(), 0);
        assert_eq!(tracker.stats().opened, 1);
    }

    #[tokio::test]
    async fn cancelling_wakes_an_idle_reader_and_closes_the_socket() {
        let tracker = ConnectionTracker::default();
        let cancel = CancellationToken::new();
        let (local, mut remote) = tokio::io::duplex(64);
        let guard = tracker.register("direct".into(), "tcp");
        let stream = TrackedStream::new(local, guard, &cancel);
        // Split so that reading and writing happen on different tasks.
        let (mut reader, mut writer) = tokio::io::split(stream);
        let reading = tokio::spawn(async move { reader.read_u8().await });
        writer.write_all(b"x").await.unwrap();
        tokio::task::yield_now().await;

        cancel.cancel();
        let error = reading.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(writer.write_all(b"y").await.is_err());
        assert_eq!(remote.read_u8().await.unwrap(), b'x');
        assert!(remote.read_u8().await.is_err(), "peer sees the close");
        assert_eq!(tracker.stats().aborted, 1);
    }
}
