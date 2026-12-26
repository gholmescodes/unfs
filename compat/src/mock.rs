//! Local stand-ins for filters and the servers behind them. Everything listens
//! on loopback, and nothing here is modelled on a product's internals.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::Result;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

/// Shared state that a test can inspect or change while a mock is running.
#[derive(Debug, Default)]
pub struct Shared<T>(Arc<Mutex<T>>);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Shared<T> {
    pub fn new(value: T) -> Self {
        Self(Arc::new(Mutex::new(value)))
    }

    fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set(&self, value: T) {
        *self.lock() = value;
    }
}

impl<T: Clone> Shared<T> {
    pub fn get(&self) -> T {
        self.lock().clone()
    }
}

/// A filtering DNS server. The first label of a name decides the answer:
/// `blocked` does not exist, `sinkhole` is 0.0.0.0, `error` is a server failure,
/// `silent` gets no reply, and everything else is 127.0.0.1.
#[derive(Debug)]
pub struct Dns {
    pub port: u16,
    pub queries: Shared<usize>,
    /// While true, no query is answered.
    pub outage: Shared<bool>,
}

impl Dns {
    pub async fn start() -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let dns = Self {
            port: socket.local_addr()?.port(),
            queries: Shared::default(),
            outage: Shared::default(),
        };
        let (queries, outage) = (dns.queries.clone(), dns.outage.clone());
        tokio::spawn(async move {
            let mut packet = [0; 1500];
            while let Ok((length, client)) = socket.recv_from(&mut packet).await {
                *queries.lock() += 1;
                if outage.get() {
                    continue;
                }
                if let Some(reply) = answer(&packet[..length]) {
                    let _ = socket.send_to(&reply, client).await;
                }
            }
        });
        Ok(dns)
    }
}

/// Builds a reply to a DNS query (RFC 1035 §4.1), or `None` to stay silent.
fn answer(query: &[u8]) -> Option<Vec<u8>> {
    const HEADER: usize = 12;
    let first_length = usize::from(*query.get(HEADER)?);
    let first = query
        .get(HEADER + 1..HEADER + 1 + first_length)?
        .to_ascii_lowercase();
    let mut end = HEADER;
    while *query.get(end)? != 0 {
        end += 1 + usize::from(query[end]);
    }
    let question = query.get(HEADER..end + 5)?;
    let wants_ipv4 = question[question.len() - 4..] == [0, 1, 0, 1];
    let (code, address) = match first.as_slice() {
        b"silent" => return None,
        b"blocked" => (3, None),
        b"error" => (2, None),
        b"sinkhole" => (0, Some([0, 0, 0, 0])),
        _ => (0, Some([127, 0, 0, 1])),
    };
    let address = address.filter(|_| wants_ipv4);
    let mut reply = query[..2].to_vec();
    reply.extend([0x81, 0x80 | code, 0, 1, 0, u8::from(address.is_some())]);
    reply.extend([0; 4]);
    reply.extend(question);
    if let Some(address) = address {
        // The name (a pointer to the question), type A, class IN, a TTL of 60
        // seconds, and a four-byte address.
        reply.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend(address);
    }
    Some(reply)
}

/// A certificate authority that can issue server certificates.
#[derive(Debug)]
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    pem: tempfile::NamedTempFile,
}

impl Authority {
    pub fn new(name: &str) -> Result<Self> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let certificate = params.self_signed(&key)?;
        let pem = tempfile::NamedTempFile::new()?;
        std::fs::write(pem.path(), certificate.pem())?;
        Ok(Self {
            issuer: Issuer::new(params, key),
            pem,
        })
    }

    pub fn pem_path(&self) -> &std::path::Path {
        self.pem.path()
    }

    pub fn server(&self, name: &str) -> Result<TlsAcceptor> {
        let key = KeyPair::generate()?;
        let certificate =
            CertificateParams::new(vec![name.to_owned()])?.signed_by(&key, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

pub const BLOCK_PAGE_HOST: &str = "blockpage.test";
pub const BLOCK_PAGE_TEXT: &str = "This site is blocked by Mock Filter";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Behavior {
    Serve,
    ServeAfter(Duration),
    /// Keep the connection open for further data, echoing it.
    Echo,
    RedirectToBlockPage,
    ShowBlockPage,
    /// Accept the connection but never respond.
    Stall,
    /// Break the connection with a TCP reset.
    Reset,
    /// Close halfway through the response.
    CutShort,
}

/// A web server, or a filter answering in its place.
#[derive(Debug)]
pub struct Web {
    pub address: SocketAddr,
    pub behavior: Shared<Behavior>,
    /// TCP connections accepted.
    pub connections: Shared<usize>,
    /// Requests that arrived in readable form.
    pub requests: Shared<usize>,
}

impl Web {
    pub async fn start(behavior: Behavior, tls: Option<TlsAcceptor>) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let web = Self {
            address: listener.local_addr()?,
            behavior: Shared::new(behavior),
            connections: Shared::default(),
            requests: Shared::default(),
        };
        let (behavior, requests) = (web.behavior.clone(), web.requests.clone());
        let connections = web.connections.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                *connections.lock() += 1;
                let (behavior, requests, tls) = (behavior.get(), requests.clone(), tls.clone());
                tokio::spawn(async move {
                    if behavior == Behavior::Reset {
                        // Closing with a zero linger time sends a reset.
                        let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                        return;
                    }
                    match tls {
                        None => respond(stream, behavior, requests).await,
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                respond(stream, behavior, requests).await;
                            }
                        }
                    }
                });
            }
        });
        Ok(web)
    }
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
        if head.len() > 16 * 1024 {
            return None;
        }
    }
    String::from_utf8(head).ok()
}

async fn respond(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    behavior: Behavior,
    requests: Shared<usize>,
) {
    if behavior == Behavior::Echo {
        let mut buffer = [0; 1024];
        while let Ok(length @ 1..) = stream.read(&mut buffer).await {
            if stream.write_all(&buffer[..length]).await.is_err() {
                return;
            }
        }
        return;
    }
    if read_head(&mut stream).await.is_none() {
        return;
    }
    *requests.lock() += 1;
    let page = |body: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    let response = match behavior {
        Behavior::Serve | Behavior::Echo | Behavior::Reset => page("hello"),
        Behavior::ServeAfter(delay) => {
            tokio::time::sleep(delay).await;
            page("hello")
        }
        Behavior::RedirectToBlockPage => format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{BLOCK_PAGE_HOST}/?why=policy\r\nContent-Length: 0\r\n\r\n"
        ),
        Behavior::ShowBlockPage => page(BLOCK_PAGE_TEXT),
        Behavior::Stall => return std::future::pending().await,
        Behavior::CutShort => "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhalf".into(),
    };
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// A proxy that refuses hosts whose first label is `blocked`, and connects every
/// other destination to `upstream`.
#[derive(Debug)]
pub struct Proxy {
    pub address: SocketAddr,
    pub refused: Shared<usize>,
}

impl Proxy {
    pub async fn http(upstream: SocketAddr) -> Result<Self> {
        Self::start(upstream, false).await
    }

    pub async fn socks5(upstream: SocketAddr) -> Result<Self> {
        Self::start(upstream, true).await
    }

    async fn start(upstream: SocketAddr, socks: bool) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let proxy = Self {
            address: listener.local_addr()?,
            refused: Shared::default(),
        };
        let refused = proxy.refused.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let refused = refused.clone();
                tokio::spawn(async move {
                    let allowed = if socks {
                        accept_socks5(&mut stream).await
                    } else {
                        accept_connect(&mut stream).await
                    };
                    match allowed {
                        Some(true) => {
                            if let Ok(mut server) = TcpStream::connect(upstream).await {
                                let _ = copy_bidirectional(&mut stream, &mut server).await;
                            }
                        }
                        Some(false) => *refused.lock() += 1,
                        None => {}
                    }
                });
            }
        });
        Ok(proxy)
    }
}

async fn accept_connect(stream: &mut TcpStream) -> Option<bool> {
    let head = read_head(stream).await?;
    let host = head.strip_prefix("CONNECT ")?;
    let allowed = !host.starts_with("blocked.");
    let response: &[u8] = if allowed {
        b"HTTP/1.1 200 OK\r\n\r\n"
    } else {
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
    };
    stream.write_all(response).await.ok()?;
    Some(allowed)
}

/// Supports only what the scenarios use: no authentication, and names.
async fn accept_socks5(stream: &mut TcpStream) -> Option<bool> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await.ok()?;
    let mut methods = vec![0; greeting[1].into()];
    stream.read_exact(&mut methods).await.ok()?;
    stream.write_all(&[5, 0]).await.ok()?;
    let mut head = [0; 5];
    stream.read_exact(&mut head).await.ok()?;
    if head[..4] != [5, 1, 0, 3] {
        return None;
    }
    let mut destination = vec![0; usize::from(head[4]) + 2];
    stream.read_exact(&mut destination).await.ok()?;
    let allowed = !destination.starts_with(b"blocked.");
    // Reply 2 is "connection not allowed by ruleset".
    let reply = if allowed { 0 } else { 2 };
    let response = [5, reply, 0, 1, 0, 0, 0, 0, 0, 0];
    stream.write_all(&response).await.ok()?;
    Some(allowed)
}
