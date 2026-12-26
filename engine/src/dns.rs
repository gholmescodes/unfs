//! Name resolution over plain DNS, DNS-over-TLS and DNS-over-HTTPS, with
//! caching, failover and per-resolver health.
//!
//! Hickory implements the protocols. This module supplies its sockets (so that
//! DNS obeys the same egress rules as everything else) and keeps one Hickory
//! resolver per configured server, so that failures and timings can be
//! attributed to a server.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use hickory_resolver::Resolver;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig as HickoryConfig,
};
use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{RuntimeProvider, TokioHandle, TokioTime};
use hickory_resolver::net::{DnsError as HickoryDnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RecordType};
use serde::Serialize;
use thiserror::Error;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::Host;
use crate::config::{DnsConfig, ResolverUpstream};
use crate::transport::{Egress, EgressBlocked, TlsContext, TransportError};

/// Never trust an answer for longer than this, whatever its TTL says.
const MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_NEGATIVE_TTL: Duration = Duration::from_secs(5 * 60);
/// Consecutive failures after which a resolver is tried last for a while.
const UNHEALTHY_AFTER: u32 = 2;
const COOLDOWN: Duration = Duration::from_secs(30);
/// How long to trust the operating system's list of nameservers, which changes
/// when a laptop moves between networks.
const SYSTEM_CONFIG_TTL: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum DnsError {
    /// An authoritative answer: the name has no addresses.
    #[error("the name does not exist or has no addresses")]
    NotFound,
    #[error("egress blocked: {0}")]
    Blocked(#[from] EgressBlocked),
    #[error("no resolver answered ({})", format_failures(.0))]
    AllFailed(Vec<ResolverFailure>),
    #[error("cannot set up resolver `{resolver}`: {reason}")]
    Setup { resolver: String, reason: String },
    #[error(transparent)]
    Tls(#[from] TransportError),
}

impl DnsError {
    /// Stable identifier, safe to show without revealing names.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "dns_not_found",
            Self::Blocked(_) => "egress_blocked",
            Self::AllFailed(_) => "dns_failed",
            Self::Setup { .. } | Self::Tls(_) => "dns_setup",
        }
    }
}

/// Why one resolver could not answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolverFailure {
    pub resolver: String,
    pub reason: &'static str,
}

fn format_failures(failures: &[ResolverFailure]) -> String {
    failures
        .iter()
        .map(|failure| format!("{}: {}", failure.resolver, failure.reason))
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The input was already an IP address.
    Literal,
    /// `localhost` names always mean this machine (RFC 6761).
    Loopback,
    Cache,
    Resolver,
}

#[derive(Debug, Clone, Serialize)]
pub struct Resolution {
    pub addresses: Vec<IpAddr>,
    pub source: Source,
    /// The resolver that supplied the answer, now or when it was cached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
    pub duration_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolverHealth {
    pub name: String,
    pub encrypted: bool,
    pub healthy: bool,
    pub successes: u64,
    pub failures: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<&'static str>,
}

/// Resolves names using the configured servers.
#[derive(Debug)]
pub struct DnsResolver {
    upstreams: Vec<Upstream>,
    cache: Cache,
    egress: Egress,
    timeout: Duration,
}

impl DnsResolver {
    pub fn new(
        config: &DnsConfig,
        tls: &TlsContext,
        egress: Egress,
        timeout: Duration,
    ) -> Result<Self, DnsError> {
        let upstreams = config
            .resolvers
            .iter()
            .map(|resolver| {
                let factory = Factory {
                    name: resolver.name.clone(),
                    upstream: resolver.upstream.clone(),
                    tls: tls.clone(),
                    egress: egress.clone(),
                    timeout,
                };
                Ok(Upstream {
                    client: Mutex::new(factory.build()?),
                    factory,
                    health: Mutex::default(),
                })
            })
            .collect::<Result<_, DnsError>>()?;
        Ok(Self {
            upstreams,
            cache: Cache::new(config.cache_size),
            egress,
            timeout,
        })
    }

    /// Resolves a host to at least one address.
    pub async fn resolve(&self, host: &Host) -> Result<Resolution, DnsError> {
        let started = Instant::now();
        let resolution = |addresses, source, resolver, ttl: Option<Duration>| Resolution {
            addresses,
            source,
            resolver,
            duration_ms: millis(started.elapsed()),
            ttl_secs: ttl.map(|ttl| ttl.as_secs()),
        };
        let name = match host {
            Host::Ip(ip) => return Ok(resolution(vec![*ip], Source::Literal, None, None)),
            Host::Name(name) => name,
        };
        if name == "localhost" || name.ends_with(".localhost") {
            let loopback = vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
            return Ok(resolution(loopback, Source::Loopback, None, None));
        }
        if let Some((answer, ttl)) = self.cache.get(name) {
            return match answer.addresses {
                Some(list) => Ok(resolution(
                    list,
                    Source::Cache,
                    Some(answer.resolver),
                    Some(ttl),
                )),
                None => Err(DnsError::NotFound),
            };
        }
        self.egress.binding()?;

        // The trailing dot stops search domains from being appended.
        let query = Name::from_ascii(format!("{name}.")).map_err(|_| DnsError::NotFound)?;
        let mut failures = Vec::new();
        for upstream in self.by_health() {
            let resolver = upstream.factory.name.clone();
            match upstream.lookup(query.clone(), self.timeout).await {
                Ok((addresses, ttl)) => {
                    self.cache
                        .insert(name, Some(addresses.clone()), &resolver, ttl);
                    return Ok(resolution(
                        addresses,
                        Source::Resolver,
                        Some(resolver),
                        Some(ttl),
                    ));
                }
                Err(Failure::NotFound(ttl)) => {
                    // A definite answer. Asking someone else would only spread
                    // the query further.
                    self.cache.insert(name, None, &resolver, ttl);
                    return Err(DnsError::NotFound);
                }
                Err(Failure::Upstream(reason)) => {
                    tracing::warn!(resolver, reason, "DNS resolver failed");
                    failures.push(ResolverFailure { resolver, reason });
                }
            }
        }
        Err(DnsError::AllFailed(failures))
    }

    /// Configured order, with resolvers that keep failing moved to the end.
    fn by_health(&self) -> impl Iterator<Item = &Upstream> {
        let (healthy, unhealthy): (Vec<_>, Vec<_>) = self
            .upstreams
            .iter()
            .partition(|upstream| upstream.health().is_healthy());
        healthy.into_iter().chain(unhealthy)
    }

    /// Asks every resolver for the root nameservers, a query that reveals
    /// nothing about the user, and updates their health.
    pub async fn probe(&self) {
        for upstream in &self.upstreams {
            upstream.probe(self.timeout).await;
        }
    }

    pub fn health(&self) -> Vec<ResolverHealth> {
        self.upstreams
            .iter()
            .map(|upstream| {
                let health = upstream.health();
                ResolverHealth {
                    name: upstream.factory.name.clone(),
                    encrypted: upstream.factory.upstream.is_encrypted(),
                    healthy: health.is_healthy(),
                    successes: health.successes,
                    failures: health.failures,
                    last_latency_ms: health.last_latency.map(millis),
                    last_error: health.last_error,
                }
            })
            .collect()
    }
}

pub(crate) fn millis(duration: Duration) -> f64 {
    (duration.as_secs_f64() * 1_000_000.0).round() / 1_000.0
}

enum Failure {
    NotFound(Duration),
    Upstream(&'static str),
}

impl From<NetError> for Failure {
    fn from(error: NetError) -> Self {
        // Hickory's messages contain the queried name, so they are reduced to
        // fixed categories here.
        match error {
            NetError::Dns(HickoryDnsError::NoRecordsFound(none))
                if matches!(
                    none.response_code,
                    ResponseCode::NXDomain | ResponseCode::NoError
                ) =>
            {
                let ttl = Duration::from_secs(none.negative_ttl.unwrap_or(0).into());
                Self::NotFound(ttl.min(MAX_NEGATIVE_TTL))
            }
            NetError::Dns(_) => Self::Upstream("server returned an error"),
            NetError::Timeout => Self::Upstream("timed out"),
            NetError::Io(error) if error.kind() == io::ErrorKind::TimedOut => {
                Self::Upstream("timed out")
            }
            NetError::Io(error) if error.kind() == io::ErrorKind::InvalidData => {
                // rustls reports certificate problems this way.
                Self::Upstream("secure connection failed")
            }
            NetError::Io(_) | NetError::NoConnections | NetError::ConnectionClosed => {
                Self::Upstream("unreachable")
            }
            NetError::RustlsError(_) => Self::Upstream("secure connection failed"),
            NetError::Http { .. } | NetError::H2(_) => Self::Upstream("HTTP error"),
            _ => Self::Upstream("query failed"),
        }
    }
}

#[derive(Debug, Default)]
struct Health {
    consecutive_failures: u32,
    retry_at: Option<Instant>,
    successes: u64,
    failures: u64,
    last_latency: Option<Duration>,
    last_error: Option<&'static str>,
}

impl Health {
    fn is_healthy(&self) -> bool {
        self.consecutive_failures < UNHEALTHY_AFTER
            || self.retry_at.is_some_and(|at| Instant::now() >= at)
    }

    fn success(&mut self, latency: Duration) {
        self.consecutive_failures = 0;
        self.successes += 1;
        self.last_latency = Some(latency);
        self.last_error = None;
    }

    fn failure(&mut self, reason: &'static str) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.failures += 1;
        self.last_error = Some(reason);
        self.retry_at = Some(Instant::now() + COOLDOWN);
    }
}

#[derive(Debug)]
struct Upstream {
    factory: Factory,
    client: Mutex<Client>,
    health: Mutex<Health>,
}

impl Upstream {
    fn health(&self) -> MutexGuard<'_, Health> {
        lock(&self.health)
    }

    async fn lookup(
        &self,
        name: Name,
        limit: Duration,
    ) -> Result<(Vec<IpAddr>, Duration), Failure> {
        let started = Instant::now();
        let client = self.client();
        let result = match timeout(limit, client.lookup_ip(name)).await {
            Ok(Ok(found)) => {
                let ttl = found.valid_until().saturating_duration_since(started);
                Ok((found.iter().collect(), ttl.min(MAX_TTL)))
            }
            Ok(Err(error)) => Err(error.into()),
            Err(_) => Err(Failure::Upstream("timed out")),
        };
        self.record(started, &result);
        result
    }

    async fn probe(&self, limit: Duration) {
        let started = Instant::now();
        let client = self.client();
        let result = match timeout(limit, client.lookup(Name::root(), RecordType::NS)).await {
            Ok(result) => result.map(|_| ()).map_err(Failure::from),
            Err(_) => Err(Failure::Upstream("timed out")),
        };
        self.record(started, &result);
    }

    fn record<T>(&self, started: Instant, result: &Result<T, Failure>) {
        match result {
            Err(Failure::Upstream(reason)) => self.health().failure(reason),
            _ => self.health().success(started.elapsed()),
        }
    }

    fn client(&self) -> Resolver<Runtime> {
        let mut client = lock(&self.client);
        if client.is_stale() {
            match self.factory.build() {
                // Keep the old client, and its open connections, unless the
                // nameservers really changed.
                Ok(new) if new.servers != client.servers => *client = new,
                Ok(new) => client.built = new.built,
                Err(error) => tracing::warn!(%error, "could not refresh system DNS settings"),
            }
        }
        client.resolver.clone()
    }
}

struct Client {
    resolver: Resolver<Runtime>,
    /// Set only for the system resolver, whose servers can change.
    built: Option<Instant>,
    servers: Vec<IpAddr>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("servers", &self.servers)
            .finish_non_exhaustive()
    }
}

impl Client {
    fn is_stale(&self) -> bool {
        self.built
            .is_some_and(|built| built.elapsed() > SYSTEM_CONFIG_TTL)
    }
}

/// Everything needed to create the Hickory resolver for one server.
#[derive(Debug)]
struct Factory {
    name: String,
    upstream: ResolverUpstream,
    tls: TlsContext,
    egress: Egress,
    timeout: Duration,
}

impl Factory {
    fn build(&self) -> Result<Client, DnsError> {
        let setup_error = |reason: String| DnsError::Setup {
            resolver: self.name.clone(),
            reason,
        };
        let on_port = |mut server: NameServerConfig, port: u16| {
            for connection in &mut server.connections {
                connection.port = port;
            }
            server.trust_negative_responses = true;
            vec![server]
        };
        let mut built = None;
        let servers = match &self.upstream {
            ResolverUpstream::System {} => {
                built = Some(Instant::now());
                let (config, _) = hickory_resolver::system_conf::read_system_conf()
                    .map_err(|e| setup_error(e.to_string()))?;
                config.name_servers().to_vec()
            }
            ResolverUpstream::Udp { address, port } => {
                on_port(NameServerConfig::udp_and_tcp(*address), *port)
            }
            ResolverUpstream::Tcp { address, port } => {
                on_port(NameServerConfig::tcp(*address), *port)
            }
            ResolverUpstream::Tls {
                address,
                port,
                server_name,
            } => on_port(
                NameServerConfig::tls(*address, server_name.as_str().into()),
                *port,
            ),
            ResolverUpstream::Https {
                address,
                port,
                server_name,
                path,
            } => on_port(
                NameServerConfig::https(
                    *address,
                    server_name.as_str().into(),
                    Some(path.as_str().into()),
                ),
                *port,
            ),
        };
        if servers.is_empty() {
            return Err(setup_error("no nameservers are configured".into()));
        }
        let addresses = servers.iter().map(|server| server.ip).collect();
        let runtime = Runtime {
            handle: TokioHandle::default(),
            egress: self.egress.clone(),
        };
        let mut builder =
            Resolver::builder_with_config(HickoryConfig::from_name_servers(servers), runtime)
                .with_tls_config(self.tls.client_config(&[])?);
        let options = builder.options_mut();
        options.timeout = self.timeout;
        options.attempts = 1;
        options.cache_size = 0;
        options.use_hosts_file = ResolveHosts::Never;
        options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        Ok(Client {
            resolver: builder.build().map_err(|e| setup_error(e.to_string()))?,
            built,
            servers: addresses,
        })
    }
}

/// Gives Hickory sockets that obey the engine's egress rules.
#[derive(Clone)]
struct Runtime {
    handle: TokioHandle,
    egress: Egress,
}

type SocketFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

impl RuntimeProvider for Runtime {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = UdpSocket;
    type Tcp = AsyncIoTokioAsStd<TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        self.handle.clone()
    }

    fn connect_tcp(
        &self,
        server: SocketAddr,
        local: Option<SocketAddr>,
        limit: Option<Duration>,
    ) -> SocketFuture<Self::Tcp> {
        let egress = self.egress.clone();
        Box::pin(async move {
            let socket = egress.tcp_socket(server)?;
            if let Some(local) = local {
                socket.bind(local)?;
            }
            let limit = limit.unwrap_or(Duration::from_secs(5));
            Ok(AsyncIoTokioAsStd(
                timeout(limit, socket.connect(server)).await??,
            ))
        })
    }

    fn bind_udp(&self, local: SocketAddr, _server: SocketAddr) -> SocketFuture<Self::Udp> {
        let egress = self.egress.clone();
        Box::pin(async move { UdpSocket::from_std(egress.udp_socket(local)?) })
    }
}

#[derive(Debug, Clone)]
struct Answer {
    /// `None` records that the name does not exist.
    addresses: Option<Vec<IpAddr>>,
    resolver: String,
    expires: Instant,
}

#[derive(Debug)]
struct Cache {
    capacity: usize,
    entries: Mutex<HashMap<String, Answer>>,
}

impl Cache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::default(),
        }
    }

    fn get(&self, name: &str) -> Option<(Answer, Duration)> {
        let mut entries = lock(&self.entries);
        let answer = entries.get(name)?;
        let remaining = answer.expires.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            entries.remove(name);
            return None;
        }
        Some((answer.clone(), remaining))
    }

    fn insert(&self, name: &str, addresses: Option<Vec<IpAddr>>, resolver: &str, ttl: Duration) {
        if self.capacity == 0 || ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut entries = lock(&self.entries);
        if entries.len() >= self.capacity && !entries.contains_key(name) {
            entries.retain(|_, answer| answer.expires > now);
            // Still full: drop whichever answer would expire first.
            if entries.len() >= self.capacity {
                let soonest = entries
                    .iter()
                    .min_by_key(|(_, answer)| answer.expires)
                    .map(|(name, _)| name.clone());
                if let Some(name) = soonest {
                    entries.remove(&name);
                }
            }
        }
        entries.insert(
            name.to_owned(),
            Answer {
                addresses,
                resolver: resolver.to_owned(),
                expires: now + ttl,
            },
        );
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_respects_ttl_and_capacity() {
        let cache = Cache::new(2);
        let address = || Some(vec![IpAddr::from([192, 0, 2, 1])]);
        cache.insert("never", address(), "r", Duration::ZERO);
        assert!(cache.get("never").is_none());

        cache.insert("short", address(), "r", Duration::from_millis(20));
        cache.insert("long", address(), "r", Duration::from_secs(60));
        cache.insert("new", address(), "r", Duration::from_secs(60));
        assert!(cache.get("short").is_none(), "evicted: expires first");
        assert!(cache.get("long").is_some() && cache.get("new").is_some());

        let cache = Cache::new(2);
        cache.insert("short", address(), "r", Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(30));
        assert!(cache.get("short").is_none(), "expired");
    }

    #[test]
    fn health_degrades_and_recovers() {
        let mut health = Health::default();
        health.failure("x");
        assert!(health.is_healthy());
        health.failure("x");
        assert!(!health.is_healthy());
        health.success(Duration::from_millis(1));
        assert!(health.is_healthy());
    }
}
