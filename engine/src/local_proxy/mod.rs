//! A proxy server on loopback, for programs with their own network stack, such
//! as browsers. Whatever they send to it follows the engine's policy.
//!
//! HTTP and SOCKS5 share one port: a SOCKS5 client always starts with the byte
//! 5, which cannot begin an HTTP request.

mod http;
mod socks5;
#[cfg(test)]
mod tests;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

use crate::{Engine, Secret};

#[derive(Debug, Clone, Copy)]
struct Limits {
    /// Counts tunnels as well as clients still in a handshake. Further clients
    /// wait in the operating system's queue.
    clients: usize,
    /// How long a client may take over a handshake or request head. Also how
    /// long an idle HTTP connection is kept open.
    client_timeout: Duration,
    /// How long a tunnel may be silent once one side has finished.
    half_open_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 1024,
            client_timeout: Duration::from_secs(30),
            half_open_timeout: Duration::from_secs(60),
        }
    }
}

/// Credentials that clients of a [`LocalProxy`] must present.
pub struct LocalProxyAuth {
    username: String,
    password: Secret,
    /// The value of an HTTP `Basic` authorization, without the scheme.
    basic: Zeroizing<String>,
}

impl LocalProxyAuth {
    /// Fails if HTTP or SOCKS5 could not transmit the credentials.
    pub fn new(username: &str, password: &Secret) -> io::Result<Self> {
        let length = 1..=255;
        if !length.contains(&username.len())
            || !length.contains(&password.expose().len())
            || username.contains(':')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "user name and password must be 1-255 bytes, and the user name must not contain `:`",
            ));
        }
        let pair = Zeroizing::new(format!("{username}:{}", password.expose()));
        Ok(Self {
            username: username.to_owned(),
            password: password.clone(),
            basic: Zeroizing::new(BASE64_STANDARD.encode(pair.as_bytes())),
        })
    }

    fn accepts(&self, username: &[u8], password: &[u8]) -> bool {
        let username = username.ct_eq(self.username.as_bytes());
        bool::from(username & password.ct_eq(self.password.expose().as_bytes()))
    }

    fn accepts_basic(&self, authorization: &[u8]) -> bool {
        authorization
            .split_at_checked(6)
            .is_some_and(|(scheme, value)| {
                scheme.eq_ignore_ascii_case(b"Basic ")
                    && bool::from(value.ct_eq(self.basic.as_bytes()))
            })
    }
}

impl fmt::Debug for LocalProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalProxyAuth").finish_non_exhaustive()
    }
}

struct Shared {
    engine: Engine,
    auth: Option<LocalProxyAuth>,
    limits: Limits,
    cancel: CancellationToken,
    tasks: TaskTracker,
}

impl Shared {
    /// Runs `future` until it completes or the proxy stops.
    fn spawn(&self, future: impl Future<Output = ()> + Send + 'static) {
        let cancel = self.cancel.clone();
        self.tasks.spawn(async move {
            cancel.run_until_cancelled(future).await;
        });
    }
}

/// A running local proxy. Stops when dropped.
pub struct LocalProxy {
    address: SocketAddr,
    cancel: CancellationToken,
    tasks: TaskTracker,
}

impl fmt::Debug for LocalProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalProxy")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl LocalProxy {
    /// Starts listening. `address` must be a loopback address, because traffic
    /// between client and proxy is not encrypted. Port 0 picks a free port.
    ///
    /// Without `auth`, every program on the machine can use the proxy, along
    /// with any upstream proxy or tunnel the engine is configured with.
    pub async fn bind(
        engine: Engine,
        address: SocketAddr,
        auth: Option<LocalProxyAuth>,
    ) -> io::Result<Self> {
        Self::bind_with(engine, address, auth, Limits::default()).await
    }

    async fn bind_with(
        engine: Engine,
        address: SocketAddr,
        auth: Option<LocalProxyAuth>,
        limits: Limits,
    ) -> io::Result<Self> {
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the local proxy can only listen on a loopback address",
            ));
        }
        let listener = TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let tasks = TaskTracker::new();
        let shared = Arc::new(Shared {
            engine,
            auth,
            limits,
            cancel: cancel.clone(),
            tasks: tasks.clone(),
        });
        shared.spawn(accept(listener, shared.clone()));
        Ok(Self {
            address,
            cancel,
            tasks,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Stops listening, closes all client connections and waits until done.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}

impl Drop for LocalProxy {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    let clients = Arc::new(Semaphore::new(shared.limits.clients));
    while let Ok(permit) = clients.clone().acquire_owned().await {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                // Usually too many open files. Give connections time to close.
                tracing::warn!(%error, "local proxy could not accept a connection");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let client = shared.clone();
        shared.spawn(serve(stream, client, permit));
    }
}

/// `permit` must be held for as long as the client is connected.
async fn serve(stream: TcpStream, shared: Arc<Shared>, permit: OwnedSemaphorePermit) {
    let _ = stream.set_nodelay(true);
    let mut first = [0];
    match timeout(shared.limits.client_timeout, stream.peek(&mut first)).await {
        Ok(Ok(1)) => {}
        _ => return,
    }
    if first[0] == socks5::VERSION {
        if let Err(error) = socks5::serve(stream, &shared).await {
            tracing::debug!(kind = ?error.kind(), "SOCKS5 client failed");
        }
    } else {
        http::serve(stream, shared, permit).await;
    }
}

/// Copies in both directions until both sides finish or either one fails.
///
/// A tunnel may be idle for as long as both sides are open. Once one side has
/// finished, the other must keep making progress: a client that has gone away
/// looks the same as one that only stopped sending, and must not be kept
/// waiting for by a silent upstream.
async fn relay(
    client: impl AsyncRead + AsyncWrite,
    upstream: impl AsyncRead + AsyncWrite,
    half_open_timeout: Duration,
) {
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_upstream, mut to_upstream) = tokio::io::split(upstream);
    let finished = CancellationToken::new();
    // Failures here are ordinary: peers disconnect, or the policy changes.
    let _ = tokio::try_join!(
        copy(
            &mut from_client,
            &mut to_upstream,
            &finished,
            half_open_timeout
        ),
        copy(
            &mut from_upstream,
            &mut to_client,
            &finished,
            half_open_timeout
        ),
    );
}

async fn copy(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    finished: &CancellationToken,
    half_open_timeout: Duration,
) -> io::Result<()> {
    let mut buffer = vec![0; 16 * 1024];
    loop {
        let step = async {
            let count = from.read(&mut buffer).await?;
            to.write_all(&buffer[..count]).await?;
            to.flush().await?;
            io::Result::Ok(count)
        };
        let stalled = async {
            finished.cancelled().await;
            tokio::time::sleep(half_open_timeout).await;
        };
        let count = tokio::select! {
            count = step => count?,
            () = stalled => return Err(io::ErrorKind::TimedOut.into()),
        };
        if count == 0 {
            break;
        }
    }
    finished.cancel();
    to.shutdown().await
}
