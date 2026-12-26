//! Mock servers on loopback. Nothing here touches the internet.
#![allow(clippy::unwrap_used)] // A panic is the right way for a test helper to fail.
#![allow(dead_code)] // Each test binary uses a different subset.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_server::Server;
use hickory_server::proto::rr::rdata::{A, SOA};
use hickory_server::proto::rr::{Name, RData, Record};
use hickory_server::store::in_memory::InMemoryZoneHandler;
use hickory_server::zone_handler::{AxfrPolicy, Catalog, ZoneType};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use unfs::{Engine, EngineConfig, Secret, SecretError, SecretRef, SecretStore};

pub const USER: &str = "alice";
pub const PASSWORD: &str = "correct horse";

/// Hands out [`PASSWORD`] for any reference named `good`.
#[derive(Clone, Copy)]
pub struct TestSecrets;

impl SecretStore for TestSecrets {
    fn get(&self, reference: &SecretRef) -> Result<Secret, SecretError> {
        match reference.name() {
            "good" => Ok(Secret::new(PASSWORD)),
            "bad" => Ok(Secret::new("wrong")),
            _ => Err(SecretError::NotFound(reference.clone())),
        }
    }
}

pub fn config(toml: &str) -> EngineConfig {
    toml::from_str(toml).unwrap()
}

pub fn start(toml: &str) -> Engine {
    let engine = Engine::with_secrets(config(toml), TestSecrets).unwrap();
    engine.start().unwrap();
    engine
}

pub type Log = Arc<Mutex<Vec<String>>>;

pub fn entries(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

/// A certificate authority and a server certificate signed by it.
pub struct TestTls {
    ca: tempfile::NamedTempFile,
    key: Arc<CertifiedKey>,
}

impl TestTls {
    pub fn new(names: &[&str]) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(ca.path(), ca_cert.pem()).unwrap();

        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(ToString::to_string).collect();
        let cert = CertificateParams::new(names)
            .unwrap()
            .signed_by(&key, &Issuer::new(ca_params, ca_key))
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let key = CertifiedKey::from_der(vec![cert.der().clone()], key, &provider).unwrap();
        Self {
            ca,
            key: Arc::new(key),
        }
    }

    /// Configuration line that makes an engine trust this authority.
    pub fn trust(&self) -> String {
        format!("tls.extra_ca_files = ['{}']\n", self.ca.path().display())
    }

    pub fn resolver(&self) -> Arc<SingleCertAndKey> {
        Arc::new(SingleCertAndKey::from(self.key.clone()))
    }

    pub fn server_config(&self, alpn: &[u8]) -> rustls::ServerConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(self.resolver());
        config.alpn_protocols = vec![alpn.to_vec()];
        config
    }

    fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(Arc::new(self.server_config(b"http/1.1")))
    }
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    Some(String::from_utf8(head).unwrap())
}

async fn serve_http(mut stream: impl AsyncRead + AsyncWrite + Unpin, log: Log) {
    if let Some(head) = read_head(&mut stream).await {
        log.lock().unwrap().push(head);
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        let _ = stream.write_all(response).await;
        let _ = stream.shutdown().await;
    }
}

/// An HTTP server, over TLS if a certificate is given. Logs request heads.
pub async fn origin(tls: Option<&TestTls>) -> (SocketAddr, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let log = Log::default();
    let acceptor = tls.map(TestTls::acceptor);
    tokio::spawn({
        let log = log.clone();
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (log, acceptor) = (log.clone(), acceptor.clone());
                tokio::spawn(async move {
                    match acceptor {
                        None => serve_http(stream, log).await,
                        Some(acceptor) => {
                            if let Ok(stream) = acceptor.accept(stream).await {
                                serve_http(stream, log).await;
                            }
                        }
                    }
                });
            }
        }
    });
    (address, log)
}

/// A server that sends back whatever it receives.
pub async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

/// An address that refuses connections.
pub async fn closed() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

async fn relay(mut client: impl AsyncRead + AsyncWrite + Unpin, upstream: SocketAddr) {
    if let Ok(mut server) = TcpStream::connect(upstream).await {
        let _ = copy_bidirectional(&mut client, &mut server).await;
    }
}

/// An HTTP proxy that forwards every destination to `upstream`, so tests can
/// use names that exist nowhere else. Logs request heads.
pub async fn http_proxy(
    upstream: SocketAddr,
    authorization: Option<String>,
    tls: Option<&TestTls>,
) -> (SocketAddr, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let log = Log::default();
    let acceptor = tls.map(TestTls::acceptor);
    tokio::spawn({
        let log = log.clone();
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (log, authorization) = (log.clone(), authorization.clone());
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    match acceptor {
                        None => http_proxy_session(stream, upstream, authorization, log).await,
                        Some(acceptor) => {
                            if let Ok(stream) = acceptor.accept(stream).await {
                                http_proxy_session(stream, upstream, authorization, log).await;
                            }
                        }
                    }
                });
            }
        }
    });
    (address, log)
}

async fn http_proxy_session(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    upstream: SocketAddr,
    authorization: Option<String>,
    log: Log,
) {
    let Some(head) = read_head(&mut stream).await else {
        return;
    };
    log.lock().unwrap().push(head.clone());
    let allowed = authorization.is_none_or(|expected| {
        head.lines().any(|line| {
            line.split_once(": ").is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("proxy-authorization") && value == expected
            })
        })
    });
    if !allowed {
        let _ = stream
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            .await;
    } else if head.starts_with("CONNECT refused.test:") {
        let _ = stream
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await;
    } else if head.starts_with("CONNECT greeting.test:") {
        // The destination's first bytes arrive together with the response.
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nwelcome").await;
        let _ = stream.shutdown().await;
    } else if head.starts_with("CONNECT ") {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        relay(stream, upstream).await;
    } else if let Ok(mut server) = TcpStream::connect(upstream).await {
        let _ = server.write_all(head.as_bytes()).await;
        let _ = copy_bidirectional(&mut stream, &mut server).await;
    }
}

/// A SOCKS5 proxy that forwards every destination to `upstream`. Logs
/// `type:host:port` for each request.
pub async fn socks5_proxy(upstream: SocketAddr, auth: bool) -> (SocketAddr, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let log = Log::default();
    tokio::spawn({
        let log = log.clone();
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(socks5_session(stream, upstream, auth, log.clone()));
            }
        }
    });
    (address, log)
}

async fn socks5_session(
    mut stream: TcpStream,
    upstream: SocketAddr,
    auth: bool,
    log: Log,
) -> std::io::Result<()> {
    assert_eq!(stream.read_u8().await?, 5);
    let mut methods = vec![0; stream.read_u8().await?.into()];
    stream.read_exact(&mut methods).await?;
    let method = if auth { 2 } else { 0 };
    if !methods.contains(&method) {
        return stream.write_all(&[5, 0xff]).await;
    }
    stream.write_all(&[5, method]).await?;
    if auth {
        assert_eq!(stream.read_u8().await?, 1);
        let user = read_field(&mut stream).await?;
        let password = read_field(&mut stream).await?;
        let ok = user == USER && password == PASSWORD;
        stream.write_all(&[1, u8::from(!ok)]).await?;
        if !ok {
            return Ok(());
        }
    }
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    assert_eq!(head[..3], [5, 1, 0]);
    let host = match head[3] {
        1 => {
            let mut ip = [0; 4];
            stream.read_exact(&mut ip).await?;
            format!("ipv4:{}", std::net::Ipv4Addr::from(ip))
        }
        3 => format!("name:{}", read_field(&mut stream).await?),
        4 => {
            let mut ip = [0; 16];
            stream.read_exact(&mut ip).await?;
            format!("ipv6:{}", std::net::Ipv6Addr::from(ip))
        }
        other => panic!("unexpected address type {other}"),
    };
    let port = stream.read_u16().await?;
    log.lock().unwrap().push(format!("{host}:{port}"));
    if host == "name:refused.test" {
        return stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    }
    // Reply with a name as the bound address: legal, and easy to misparse.
    stream
        .write_all(b"\x05\x00\x00\x03\x05bound\x00\x50")
        .await?;
    relay(stream, upstream).await;
    Ok(())
}

async fn read_field(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut value = vec![0; stream.read_u8().await?.into()];
    stream.read_exact(&mut value).await?;
    Ok(String::from_utf8(value).unwrap())
}

/// A DNS server for the zone `test.`, in which `host.test` is 127.0.0.1.
pub struct DnsServer {
    server: Server<Catalog>,
}

impl DnsServer {
    pub fn new() -> Self {
        let origin = Name::from_ascii("test.").unwrap();
        let mut zone =
            InMemoryZoneHandler::<hickory_server::net::runtime::TokioRuntimeProvider>::empty(
                origin.clone(),
                ZoneType::Primary,
                AxfrPolicy::Deny,
            );
        let soa = SOA::new(origin.clone(), origin.clone(), 1, 60, 60, 60, 60);
        zone.upsert_mut(Record::from_rdata(origin.clone(), 60, RData::SOA(soa)), 0);
        let host = Name::from_ascii("host.test.").unwrap();
        let address = RData::A(A::new(127, 0, 0, 1));
        zone.upsert_mut(Record::from_rdata(host, 60, address), 0);
        let mut catalog = Catalog::new();
        catalog.upsert(origin.into(), vec![Arc::new(zone)]);
        Self {
            server: Server::new(catalog),
        }
    }

    pub async fn udp(&mut self) -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        self.server.register_socket(socket);
        port
    }

    async fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    pub async fn tcp(&mut self) -> u16 {
        let (listener, port) = Self::listener().await;
        self.server
            .register_listener(listener, Duration::from_secs(5), 4096);
        port
    }

    pub async fn tls(&mut self, tls: &TestTls) -> u16 {
        let (listener, port) = Self::listener().await;
        let config = Arc::new(tls.server_config(b"dot"));
        self.server
            .register_tls_listener_with_tls_config(listener, Duration::from_secs(5), config)
            .unwrap();
        port
    }

    pub async fn https(&mut self, tls: &TestTls, path: &str) -> u16 {
        let (listener, port) = Self::listener().await;
        let config = Arc::new(tls.server_config(b"h2"));
        self.server
            .register_https_listener_with_tls_config(
                listener,
                Duration::from_secs(5),
                config,
                None,
                path.into(),
            )
            .unwrap();
        port
    }
}

/// One `[[dns.resolvers]]` entry.
pub fn resolver(name: &str, protocol: &str, port: u16, extra: &str) -> String {
    format!(
        "[[dns.resolvers]]\nname='{name}'\nprotocol='{protocol}'\naddress='127.0.0.1'\nport={port}\n{extra}\n"
    )
}

/// One `[[proxies]]` entry.
pub fn proxy(name: &str, protocol: &str, address: SocketAddr, secret: Option<&str>) -> String {
    let auth = secret.map_or(String::new(), |secret| {
        format!("auth={{username='{USER}',password_ref='test:{secret}'}}\n")
    });
    format!(
        "[[proxies]]\nname='{name}'\nprotocol='{protocol}'\nhost='{}'\nport={}\n{auth}",
        address.ip(),
        address.port()
    )
}
