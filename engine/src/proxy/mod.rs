//! Client side of HTTP, HTTPS and SOCKS5 proxies.
//!
//! This crate speaks the proxy protocols over a stream the caller has already
//! connected to the proxy. Names are always sent to the proxy unresolved, so
//! using a proxy does not reveal destinations to the local DNS resolver.

mod http_connect;
mod socks5;

use std::io;
use std::time::Duration;

use crate::config::{ProxyConfig, ProxyProtocol};
use crate::transport::{BoxedStream, TlsContext, TransportError};
use crate::{Host, Secret, SecretError, SecretStore, Target, TargetError};
use base64::Engine as _;
use http::HeaderValue;
use thiserror::Error;
use tokio::time::timeout;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("{0} with the proxy timed out")]
    Timeout(&'static str),
    #[error("the proxy requires credentials it was not given")]
    AuthenticationRequired,
    #[error("the proxy rejected the configured credentials")]
    AuthenticationRejected,
    /// The proxy works, but could not or would not reach the destination.
    #[error("the proxy could not connect to the destination: {0}")]
    TargetUnreachable(String),
    #[error("the proxy sent an invalid response: {0}")]
    Protocol(&'static str),
    #[error("lost the connection to the proxy: {0}")]
    Io(#[from] io::Error),
    #[error("could not secure the connection to the proxy: {0}")]
    Tls(#[source] TransportError),
}

impl ProxyError {
    /// Stable identifier, safe to show without revealing destinations.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Timeout(_) => "proxy_timeout",
            Self::AuthenticationRequired => "proxy_auth_required",
            Self::AuthenticationRejected => "proxy_auth_rejected",
            Self::TargetUnreachable(_) => "proxy_target_unreachable",
            Self::Protocol(_) => "proxy_protocol",
            Self::Io(_) => "proxy_io",
            Self::Tls(_) => "proxy_tls",
        }
    }

    /// Whether the proxy itself is at fault, as opposed to the destination.
    pub fn is_proxy_fault(&self) -> bool {
        !matches!(self, Self::TargetUnreachable(_))
    }
}

/// Why a [`ProxyClient`] could not be built from its configuration.
#[derive(Debug, Error)]
pub enum ProxyConfigError {
    #[error(transparent)]
    Address(#[from] TargetError),
    #[error(transparent)]
    Secret(#[from] SecretError),
    #[error("password must be 1-255 bytes without control characters")]
    InvalidPassword,
}

#[derive(Debug, Clone)]
struct Credentials {
    username: String,
    password: Secret,
}

/// Speaks to one configured proxy.
#[derive(Debug, Clone)]
pub struct ProxyClient {
    protocol: ProxyProtocol,
    address: Target,
    credentials: Option<Credentials>,
    handshake_timeout: Duration,
}

impl ProxyClient {
    /// Resolves credentials immediately, so a missing secret is reported when
    /// the configuration is applied instead of on first use.
    pub fn new(
        config: &ProxyConfig,
        secrets: &dyn SecretStore,
        handshake_timeout: Duration,
    ) -> Result<Self, ProxyConfigError> {
        let credentials = match &config.auth {
            None => None,
            Some(auth) => {
                let password = secrets.get(&auth.password_ref)?;
                let value = password.expose();
                if !(1..=255).contains(&value.len()) || value.chars().any(char::is_control) {
                    return Err(ProxyConfigError::InvalidPassword);
                }
                Some(Credentials {
                    username: auth.username.clone(),
                    password,
                })
            }
        };
        Ok(Self {
            protocol: config.protocol,
            address: Target::new(&config.host, config.port)?,
            credentials,
            handshake_timeout,
        })
    }

    /// Where to connect before calling the other methods.
    pub fn address(&self) -> &Target {
        &self.address
    }

    /// Whether plain `http://` requests should be sent to the proxy in
    /// absolute form instead of through a tunnel. Many HTTP proxies only
    /// permit `CONNECT` to port 443.
    pub fn forwards_http(&self) -> bool {
        matches!(self.protocol, ProxyProtocol::Http | ProxyProtocol::Https)
    }

    /// Prepares a connected stream for forwarding: performs TLS with the proxy
    /// if configured, and nothing otherwise.
    pub async fn secure(
        &self,
        stream: BoxedStream,
        tls: &TlsContext,
    ) -> Result<BoxedStream, ProxyError> {
        if self.protocol != ProxyProtocol::Https {
            return Ok(stream);
        }
        let host: &Host = self.address.host();
        let stream = tls
            .connect(stream, host, &[b"http/1.1"], self.handshake_timeout)
            .await
            .map_err(ProxyError::Tls)?;
        Ok(Box::new(stream))
    }

    /// Asks the proxy for a byte tunnel to `target`.
    pub async fn tunnel(
        &self,
        stream: BoxedStream,
        target: &Target,
        tls: &TlsContext,
    ) -> Result<BoxedStream, ProxyError> {
        let stream = self.secure(stream, tls).await?;
        let handshake = async {
            match self.protocol {
                ProxyProtocol::Http | ProxyProtocol::Https => {
                    http_connect::handshake(stream, target, self.authorization()).await
                }
                ProxyProtocol::Socks5 => {
                    socks5::handshake(stream, target, self.credentials.as_ref()).await
                }
            }
        };
        timeout(self.handshake_timeout, handshake)
            .await
            .map_err(|_| ProxyError::Timeout("handshake"))?
    }

    /// `Proxy-Authorization` value for HTTP proxies, marked sensitive so HTTP
    /// libraries do not log it.
    pub fn authorization(&self) -> Option<HeaderValue> {
        let credentials = self.credentials.as_ref()?;
        let pair = Zeroizing::new(format!(
            "{}:{}",
            credentials.username,
            credentials.password.expose()
        ));
        let encoded = base64::engine::general_purpose::STANDARD.encode(pair.as_bytes());
        let mut value = HeaderValue::try_from(format!("Basic {encoded}")).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}
