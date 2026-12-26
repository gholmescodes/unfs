//! The engine: applies policy to every connection an application opens.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use http::HeaderValue;
use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{ConfigError, EngineConfig, Outbound};
use crate::diagnostics::{Recorder, Snapshot};
use crate::dns::{DnsError, DnsResolver, Resolution, ResolverHealth, millis};
use crate::proxy::{ProxyClient, ProxyError};
use crate::routing::{OutboundHealth, Router, RoutingError, Transport};
use crate::transport::{
    BoxedStream, ConnectionTracker, Egress, EgressBlocked, EgressGuard, QuicSession, TcpConnector,
    TlsContext, TlsStream, TrackedStream, TrackerStats, TransportError,
};
use crate::tunnel::{Tunnel, TunnelStatus};
use crate::{EnvSecretStore, Host, SecretStore, Target};

/// Where an engine is in its life. A stopped engine cannot be restarted; build
/// a new one instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Created,
    Running,
    Stopped,
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("the engine is not running")]
    NotRunning,
    #[error("the engine has already been started or stopped")]
    AlreadyStarted,
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("egress blocked: {0}")]
    Blocked(#[from] EgressBlocked),
    #[error(transparent)]
    Routing(#[from] RoutingError),
    #[error(transparent)]
    Dns(#[from] DnsError),
    #[error("all routes failed: {}", format_attempts(.0))]
    AllRoutesFailed(Vec<Attempt>),
    /// The connection was made, but securing it failed.
    #[error(transparent)]
    Tls(TransportError),
    #[error("abandoned because the engine stopped or its routing policy changed")]
    Superseded,
}

impl EngineError {
    /// Stable identifier, safe to show without revealing destinations.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotRunning => "not_running",
            Self::AlreadyStarted => "already_started",
            Self::Config(_) => "invalid_config",
            Self::Blocked(_) => "egress_blocked",
            Self::Routing(error) => error.code(),
            Self::Dns(error) => error.code(),
            Self::AllRoutesFailed(attempts) => match attempts.as_slice() {
                [only] => only.code,
                _ => "all_routes_failed",
            },
            Self::Tls(error) => error.code(),
            Self::Superseded => "superseded",
        }
    }
}

/// A route that was tried without success.
#[derive(Debug, Clone, Serialize)]
pub struct Attempt {
    pub outbound: Outbound,
    pub code: &'static str,
    pub message: String,
}

fn format_attempts(attempts: &[Attempt]) -> String {
    attempts
        .iter()
        .map(|attempt| format!("{}: {}", attempt.outbound, attempt.message))
        .collect::<Vec<_>>()
        .join("; ")
}

#[derive(Debug, Error)]
enum DialError {
    #[error("{0}")]
    Dns(#[from] DnsError),
    #[error("{0}")]
    Transport(#[from] TransportError),
    #[error("could not reach the proxy: {0}")]
    ProxyUnreachable(#[source] Box<DialError>),
    #[error("{0}")]
    Proxy(#[from] ProxyError),
}

impl DialError {
    fn code(&self) -> &'static str {
        match self {
            Self::Dns(error) => error.code(),
            Self::Transport(error) => error.code(),
            Self::ProxyUnreachable(_) => "proxy_unreachable",
            Self::Proxy(error) => error.code(),
        }
    }

    /// Whether the outbound is to blame, as opposed to the destination.
    fn is_outbound_fault(&self) -> bool {
        match self {
            Self::Dns(error) => matches!(error, DnsError::Blocked(_)),
            Self::Transport(error) => matches!(error, TransportError::Blocked(_)),
            Self::ProxyUnreachable(_) => true,
            Self::Proxy(error) => error.is_proxy_fault(),
        }
    }
}

/// How a connection was established.
#[derive(Debug, Clone, Serialize)]
pub struct RouteInfo {
    pub outbound: Outbound,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// How the destination was resolved. Absent when a proxy resolves it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<Resolution>,
    /// Total time including DNS, proxy handshakes and failed attempts.
    pub connect_ms: f64,
    /// Routes that were tried first and failed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed_attempts: Vec<Attempt>,
}

/// Present when requests must be written in absolute form
/// (`GET http://host/path`) because an HTTP proxy will forward them.
#[derive(Debug, Clone)]
pub struct HttpForwarding {
    /// Send as `Proxy-Authorization` with every request.
    pub proxy_authorization: Option<HeaderValue>,
}

/// An open connection. Read and write it like any Tokio stream. It is closed if
/// the engine stops or its routing policy changes.
pub struct Connection {
    pub route: RouteInfo,
    /// Only set by [`Engine::connect_http`].
    pub http_forwarding: Option<HttpForwarding>,
    stream: TrackedStream<BoxedStream>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub version: &'static str,
    pub state: EngineState,
    pub uptime_ms: u64,
    /// Increases each time a changed configuration is applied.
    pub config_generation: u64,
    /// True while a required tunnel is down and all traffic is refused.
    pub egress_blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelStatus>,
    pub active_connections: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticsReport {
    pub status: EngineStatus,
    pub resolvers: Vec<ResolverHealth>,
    pub outbounds: Vec<OutboundHealth>,
    pub connections: TrackerStats,
    pub events: Snapshot,
}

/// Result of [`Engine::apply_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Applied {
    pub generation: u64,
    pub changed: bool,
    /// Existing connections were closed because they were opened under a
    /// routing, proxy or tunnel policy that no longer applies.
    pub connections_closed: bool,
}

/// Everything derived from one configuration. Replaced as a whole, so a
/// connection never sees a mixture of old and new settings.
struct Active {
    config: EngineConfig,
    generation: u64,
    tls: TlsContext,
    dns: Arc<DnsResolver>,
    /// Resolver for the `tunnel` outbound when the tunnel is optional. A
    /// required tunnel already guards `dns`.
    tunnel_dns: Option<Arc<DnsResolver>>,
    proxies: HashMap<String, ProxyClient>,
    router: Router,
    tunnel: Option<Arc<Tunnel>>,
    /// Cancelled when connections opened under this policy must close.
    policy: CancellationToken,
    /// Stops this configuration's background tasks.
    background: CancellationToken,
}

impl Active {
    fn build(
        config: EngineConfig,
        generation: u64,
        secrets: &dyn SecretStore,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        let tls = TlsContext::new(&config.tls.extra_ca_files)
            .map_err(|e| ConfigError::single("tls.extra_ca_files", e))?;
        let mut proxies = HashMap::new();
        for (i, proxy) in config.proxies.iter().enumerate() {
            let client = ProxyClient::new(proxy, secrets, config.timeouts.handshake())
                .map_err(|e| ConfigError::single(format!("proxies[{i}]"), e))?;
            proxies.insert(proxy.name.clone(), client);
        }
        let tunnel = config.tunnel.as_ref().map(Tunnel::new).map(Arc::new);
        let build_dns = |egress| {
            DnsResolver::new(&config.dns, &tls, egress, config.timeouts.dns())
                .map(Arc::new)
                .map_err(|e| ConfigError::single("dns", e))
        };
        let (dns, tunnel_dns) = match &tunnel {
            None => (build_dns(Egress::System)?, None),
            Some(tunnel) if tunnel.required() => {
                (build_dns(Egress::Guarded(tunnel.clone()))?, None)
            }
            Some(tunnel) => (
                build_dns(Egress::System)?,
                Some(build_dns(Egress::Guarded(tunnel.clone()))?),
            ),
        };
        Ok(Self {
            router: Router::new(config.routing.clone()),
            config,
            generation,
            tls,
            dns,
            tunnel_dns,
            proxies,
            tunnel,
            policy: CancellationToken::new(),
            background: CancellationToken::new(),
        })
    }

    fn required_tunnel(&self) -> Option<&Arc<Tunnel>> {
        self.tunnel.as_ref().filter(|tunnel| tunnel.required())
    }

    fn check_egress(&self) -> Result<(), EgressBlocked> {
        self.required_tunnel()
            .map_or(Ok(()), |tunnel| tunnel.binding().map(|_| ()))
    }

    /// Chooses the sockets and resolver for an outbound.
    fn egress(&self, outbound: &Outbound) -> Result<(Egress, &DnsResolver), EgressBlocked> {
        // A required tunnel takes precedence over whatever the route says.
        if let Some(tunnel) = self.required_tunnel() {
            return Ok((Egress::Guarded(tunnel.clone()), &self.dns));
        }
        match outbound {
            Outbound::Tunnel => match (&self.tunnel, &self.tunnel_dns) {
                (Some(tunnel), Some(dns)) => Ok((Egress::Guarded(tunnel.clone()), dns)),
                _ => Err(EgressBlocked("no tunnel is configured".into())),
            },
            Outbound::Interface(name) => Ok((Egress::Interface(name.clone()), &self.dns)),
            Outbound::Block => Err(EgressBlocked("blocked by a routing rule".into())),
            Outbound::Direct | Outbound::Proxy(_) => Ok((Egress::System, &self.dns)),
        }
    }
}

struct Lifecycle {
    state: EngineState,
    started: Option<Instant>,
    active: Arc<Active>,
}

struct Inner {
    lifecycle: RwLock<Lifecycle>,
    secrets: Box<dyn SecretStore>,
    connections: ConnectionTracker,
    recorder: Arc<Recorder>,
    tasks: TaskTracker,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let lifecycle = self
            .lifecycle
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        lifecycle.active.policy.cancel();
        lifecycle.active.background.cancel();
    }
}

/// Handle to a networking engine. Clones share the same engine. Dropping the
/// last handle closes its connections.
///
/// The engine runs on the Tokio runtime of its caller and must be used from
/// within one.
#[derive(Clone)]
pub struct Engine(Arc<Inner>);

impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engine")
            .field("state", &self.read().state)
            .finish_non_exhaustive()
    }
}

/// What the caller will do with a dialled stream.
#[derive(Clone, Copy, PartialEq)]
enum Purpose {
    Bytes,
    PlainHttp,
}

// A boxed future rather than `AsyncFn`, whose futures the compiler cannot yet
// prove to be `Send` in general; applications need to spawn these.
type DialFuture<'a, T> = BoxFuture<'a, Result<(T, Option<Resolution>), DialError>>;

struct Dialled {
    stream: BoxedStream,
    dns: Option<Resolution>,
    http_forwarding: Option<HttpForwarding>,
}

impl Engine {
    /// Builds an engine that reads proxy passwords from the environment.
    pub fn new(config: EngineConfig) -> Result<Self, EngineError> {
        Self::with_secrets(config, EnvSecretStore)
    }

    /// Builds an engine with a custom source of secrets. Validates the
    /// configuration but opens no connections.
    pub fn with_secrets(
        config: EngineConfig,
        secrets: impl SecretStore + 'static,
    ) -> Result<Self, EngineError> {
        let recorder = Arc::new(Recorder::new(config.diagnostics.clone()));
        let active = Arc::new(Active::build(config, 1, &secrets)?);
        Ok(Self(Arc::new(Inner {
            lifecycle: RwLock::new(Lifecycle {
                state: EngineState::Created,
                started: None,
                active,
            }),
            secrets: Box::new(secrets),
            connections: ConnectionTracker::default(),
            recorder,
            tasks: TaskTracker::new(),
        })))
    }

    /// Allows connections and starts background monitoring.
    pub fn start(&self) -> Result<(), EngineError> {
        let mut lifecycle = self.write();
        if lifecycle.state != EngineState::Created {
            return Err(EngineError::AlreadyStarted);
        }
        lifecycle.state = EngineState::Running;
        lifecycle.started = Some(Instant::now());
        self.spawn_background(&lifecycle.active);
        tracing::info!("engine started");
        Ok(())
    }

    /// Closes all connections and waits for background tasks to finish.
    /// Calling it again has no effect.
    pub async fn shutdown(&self) {
        {
            let mut lifecycle = self.write();
            if lifecycle.state != EngineState::Stopped {
                tracing::info!("engine stopped");
            }
            lifecycle.state = EngineState::Stopped;
            lifecycle.active.policy.cancel();
            lifecycle.active.background.cancel();
            self.0.tasks.close();
        }
        self.0.tasks.wait().await;
    }

    /// Replaces the configuration. If it is invalid, nothing changes.
    ///
    /// Connections opened under the old policy are closed when routing, proxies
    /// or the tunnel change, so that none outlives the rules that allowed it.
    pub fn apply_config(&self, config: EngineConfig) -> Result<Applied, EngineError> {
        // Held throughout, so that concurrent updates apply one at a time.
        let mut lifecycle = self.write();
        if lifecycle.state == EngineState::Stopped {
            return Err(EngineError::NotRunning);
        }
        let old = lifecycle.active.clone();
        if old.config == config {
            return Ok(Applied {
                generation: old.generation,
                changed: false,
                connections_closed: false,
            });
        }
        let mut new = Active::build(config, old.generation + 1, self.0.secrets.as_ref())?;
        let same_policy = old.config.routing == new.config.routing
            && old.config.proxies == new.config.proxies
            && old.config.tunnel == new.config.tunnel;
        if same_policy {
            new.policy = old.policy.clone();
        } else {
            old.policy.cancel();
        }
        old.background.cancel();
        self.0.recorder.configure(new.config.diagnostics.clone());
        let generation = new.generation;
        lifecycle.active = Arc::new(new);
        if lifecycle.state == EngineState::Running {
            self.spawn_background(&lifecycle.active);
        }
        tracing::info!(generation, "configuration applied");
        Ok(Applied {
            generation,
            changed: true,
            connections_closed: !same_policy,
        })
    }

    pub fn config(&self) -> EngineConfig {
        self.read().active.config.clone()
    }

    pub fn status(&self) -> EngineStatus {
        let lifecycle = self.read();
        let tunnel = lifecycle.active.tunnel.as_ref().map(|t| t.status());
        EngineStatus {
            version: env!("CARGO_PKG_VERSION"),
            state: lifecycle.state,
            uptime_ms: lifecycle
                .started
                .map_or(0, |started| started.elapsed().as_millis() as u64),
            config_generation: lifecycle.active.generation,
            egress_blocked: tunnel.as_ref().is_some_and(|t| t.required && !t.up),
            tunnel,
            active_connections: self.0.connections.active_count(),
        }
    }

    pub fn diagnostics(&self) -> DiagnosticsReport {
        let status = self.status();
        let active = self.read().active.clone();
        DiagnosticsReport {
            status,
            resolvers: active.dns.health(),
            outbounds: active.router.health(),
            connections: self.0.connections.stats(),
            events: self.0.recorder.snapshot(),
        }
    }

    /// Resolves a host with the configured resolvers.
    pub async fn resolve(&self, host: &Host) -> Result<Resolution, EngineError> {
        let active = self.running()?;
        let resolved = self.resolve_with(&active.dns, host);
        let result = active
            .policy
            .run_until_cancelled(resolved)
            .await
            .ok_or(EngineError::Superseded)?;
        result.map_err(|error| {
            self.0.recorder.error(error.code(), None, &error);
            error.into()
        })
    }

    /// Opens a TCP connection to `target` along the configured route.
    pub async fn connect(&self, target: &Target) -> Result<Connection, EngineError> {
        self.open(&*self.running()?, target, Purpose::Bytes).await
    }

    /// Opens a connection for plain `http://` requests. If the route uses an
    /// HTTP proxy, the result is a connection to that proxy and
    /// [`Connection::http_forwarding`] is set.
    pub async fn connect_http(&self, target: &Target) -> Result<Connection, EngineError> {
        self.open(&*self.running()?, target, Purpose::PlainHttp)
            .await
    }

    /// Opens a TLS connection to `target`, verifying its certificate.
    pub async fn connect_tls(
        &self,
        target: &Target,
        alpn: &[&[u8]],
    ) -> Result<(TlsStream, RouteInfo), EngineError> {
        let active = self.running()?;
        let connection = self.open(&active, target, Purpose::Bytes).await?;
        let route = connection.route.clone();
        let stream = active
            .tls
            .connect(
                Box::new(connection),
                target.host(),
                alpn,
                active.config.timeouts.handshake(),
            )
            .await
            .map_err(|error| {
                let outbound = Some(route.outbound.to_string());
                self.0.recorder.error(error.code(), outbound, &error);
                EngineError::Tls(error)
            })?;
        Ok((stream, route))
    }

    /// Opens a QUIC connection to `target`. Fails if the only routes are
    /// proxies, since those cannot carry QUIC.
    pub async fn connect_quic(
        &self,
        target: &Target,
        alpn: &[&[u8]],
    ) -> Result<(quinn::Connection, RouteInfo), EngineError> {
        let active = self.running()?;
        let (session, route) = self
            .route(&active, target, Transport::Udp, "quic", |outbound| {
                let active = &active;
                Box::pin(async move {
                    let (egress, dns) = active.egress(&outbound).map_err(TransportError::from)?;
                    let (addresses, resolution) = self.addresses(dns, target).await?;
                    let session = QuicSession::connect(
                        &egress,
                        &active.tls,
                        &addresses,
                        target.host(),
                        alpn,
                        active.config.timeouts.connect(),
                    )
                    .await?;
                    Ok((session, Some(resolution)))
                })
            })
            .await?;
        let connection = session.connection().clone();
        let guard = self
            .0
            .connections
            .register(route.outbound.to_string(), "quic");
        let policy = active.policy.clone();
        self.0.tasks.spawn(async move {
            let closed = session.connection().closed();
            if policy.run_until_cancelled(closed).await.is_none() {
                guard.record_abort();
                session
                    .connection()
                    .close(0u32.into(), b"closed by network engine");
            }
        });
        Ok((connection, route))
    }

    async fn open(
        &self,
        active: &Active,
        target: &Target,
        purpose: Purpose,
    ) -> Result<Connection, EngineError> {
        let (dialled, route) = self
            .route(active, target, Transport::Tcp, "tcp", |outbound| {
                Box::pin(async move {
                    let dialled = self.dial(active, &outbound, target, purpose).await?;
                    let dns = dialled.dns.clone();
                    Ok((dialled, dns))
                })
            })
            .await?;
        let guard = self
            .0
            .connections
            .register(route.outbound.to_string(), "tcp");
        Ok(Connection {
            route,
            http_forwarding: dialled.http_forwarding,
            stream: TrackedStream::new(dialled.stream, guard, &active.policy),
        })
    }

    /// Tries each permitted outbound in turn until `dial` succeeds.
    async fn route<'a, T>(
        &self,
        active: &Active,
        target: &Target,
        transport: Transport,
        protocol: &'static str,
        dial: impl Fn(Outbound) -> DialFuture<'a, T>,
    ) -> Result<(T, RouteInfo), EngineError> {
        let started = Instant::now();
        let recorder = &self.0.recorder;
        active.check_egress().inspect_err(|error| {
            recorder.error("egress_blocked", None, error);
        })?;
        let plan = active
            .router
            .plan(target, transport)
            .inspect_err(|error| recorder.error(error.code(), None, error))?;
        let mut failed_attempts = Vec::new();
        for outbound in plan.outbounds {
            let result = active
                .policy
                .run_until_cancelled(dial(outbound.clone()))
                .await
                .ok_or(EngineError::Superseded)?;
            match result {
                Ok((value, dns)) => {
                    active.router.report_success(&outbound);
                    let elapsed = started.elapsed();
                    recorder.connection(outbound.to_string(), protocol, elapsed, target);
                    let route = RouteInfo {
                        outbound,
                        rule: plan.rule,
                        dns,
                        connect_ms: millis(elapsed),
                        failed_attempts,
                    };
                    return Ok((value, route));
                }
                Err(error) => {
                    if error.is_outbound_fault() {
                        active.router.report_failure(&outbound);
                    }
                    recorder.error(error.code(), Some(outbound.to_string()), &error);
                    tracing::debug!(%outbound, code = error.code(), "route failed");
                    failed_attempts.push(Attempt {
                        outbound,
                        code: error.code(),
                        message: error.to_string(),
                    });
                }
            }
        }
        Err(EngineError::AllRoutesFailed(failed_attempts))
    }

    async fn dial(
        &self,
        active: &Active,
        outbound: &Outbound,
        target: &Target,
        purpose: Purpose,
    ) -> Result<Dialled, DialError> {
        let (egress, dns) = active.egress(outbound).map_err(TransportError::from)?;
        let tcp = TcpConnector::new(egress, active.config.timeouts.connect());

        let Outbound::Proxy(name) = outbound else {
            let (stream, resolution) = self.connect_tcp(&tcp, dns, target).await?;
            return Ok(Dialled {
                stream,
                dns: Some(resolution),
                http_forwarding: None,
            });
        };
        // Validation guarantees the proxy exists; fail closed regardless.
        let proxy = active.proxies.get(name).ok_or_else(|| {
            TransportError::from(EgressBlocked(format!("proxy `{name}` is not configured")))
        })?;
        let (stream, _) = self
            .connect_tcp(&tcp, dns, proxy.address())
            .await
            .map_err(|error| DialError::ProxyUnreachable(Box::new(error)))?;
        let forward = purpose == Purpose::PlainHttp && proxy.forwards_http();
        let stream = if forward {
            proxy.secure(stream, &active.tls).await?
        } else {
            proxy.tunnel(stream, target, &active.tls).await?
        };
        Ok(Dialled {
            stream,
            dns: None,
            http_forwarding: forward.then(|| HttpForwarding {
                proxy_authorization: proxy.authorization(),
            }),
        })
    }

    async fn connect_tcp(
        &self,
        tcp: &TcpConnector,
        dns: &DnsResolver,
        target: &Target,
    ) -> Result<(BoxedStream, Resolution), DialError> {
        let (addresses, resolution) = self.addresses(dns, target).await?;
        Ok((Box::new(tcp.connect(&addresses).await?), resolution))
    }

    async fn addresses(
        &self,
        dns: &DnsResolver,
        target: &Target,
    ) -> Result<(Vec<SocketAddr>, Resolution), DnsError> {
        let resolution = self.resolve_with(dns, target.host()).await?;
        let addresses = resolution
            .addresses
            .iter()
            .map(|&ip| SocketAddr::new(ip, target.port()))
            .collect();
        Ok((addresses, resolution))
    }

    async fn resolve_with(&self, dns: &DnsResolver, host: &Host) -> Result<Resolution, DnsError> {
        let started = Instant::now();
        let result = dns.resolve(host).await;
        self.0.recorder.dns(host, started.elapsed(), &result);
        result
    }

    fn spawn_background(&self, active: &Arc<Active>) {
        // Tasks must not hold `Inner`, or dropping the engine would never
        // cancel them.
        if let Some(tunnel) = active.tunnel.clone() {
            let cancel = active.background.clone();
            let recorder = self.0.recorder.clone();
            self.0.tasks.spawn(async move {
                tunnel
                    .monitor(cancel, |status| match &status.reason {
                        None => tracing::info!(interface = status.interface, "tunnel is up"),
                        Some(reason) => {
                            tracing::warn!(reason, required = status.required, "tunnel is down");
                            recorder.error("tunnel_down", Some("tunnel".into()), reason);
                        }
                    })
                    .await;
            });
        }
        let interval = active.config.dns.health_check_interval_secs;
        if interval > 0 {
            let cancel = active.background.clone();
            let dns = active.dns.clone();
            self.0.tasks.spawn(async move {
                let mut ticks = tokio::time::interval(Duration::from_secs(interval));
                let probing = async {
                    loop {
                        ticks.tick().await;
                        dns.probe().await;
                    }
                };
                cancel.run_until_cancelled(probing).await;
            });
        }
    }

    pub(crate) fn check_timeout(&self) -> Duration {
        self.read().active.config.timeouts.check()
    }

    fn running(&self) -> Result<Arc<Active>, EngineError> {
        let lifecycle = self.read();
        match lifecycle.state {
            EngineState::Running => Ok(lifecycle.active.clone()),
            _ => Err(EngineError::NotRunning),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, Lifecycle> {
        self.0
            .lifecycle
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Lifecycle> {
        self.0
            .lifecycle
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
