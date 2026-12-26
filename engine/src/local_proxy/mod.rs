//! A proxy server on loopback, for programs with their own network stack, such
//! as browsers. Whatever they send to it follows the engine's policy.
//!
//! HTTP and SOCKS5 share one port: a SOCKS5 client always starts with the byte
//! 5, which cannot begin an HTTP request.

mod http;
mod socks5;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

use crate::{Connection, Engine, Secret};

/// Further clients wait in the operating system's queue.
const MAX_CLIENTS: usize = 1024;
/// How long a client may take over a handshake or request head. Also how long
/// an idle HTTP connection is kept open.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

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
    let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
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
        shared.spawn(async move {
            serve(stream, client).await;
            drop(permit);
        });
    }
}

async fn serve(stream: TcpStream, shared: Arc<Shared>) {
    let _ = stream.set_nodelay(true);
    let mut first = [0];
    match timeout(CLIENT_TIMEOUT, stream.peek(&mut first)).await {
        Ok(Ok(1)) => {}
        _ => return,
    }
    if first[0] == socks5::VERSION {
        if let Err(error) = socks5::serve(stream, &shared).await {
            tracing::debug!(kind = ?error.kind(), "SOCKS5 client failed");
        }
    } else {
        http::serve(stream, shared).await;
    }
}

/// Copies in both directions until both sides finish or either one fails.
async fn relay(mut client: impl AsyncRead + AsyncWrite + Unpin, mut upstream: Connection) {
    // Failures here are ordinary: peers disconnect, or the policy changes.
    let _ = copy_bidirectional(&mut client, &mut upstream).await;
}
