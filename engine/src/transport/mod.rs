//! Outgoing connections for UNFS: TCP, TLS and QUIC.
//!
//! Every socket UNFS opens, including those used for DNS, comes from
//! [`Egress`]. That single choke point is what makes tunnel leak protection
//! enforceable: if the egress is blocked, no socket is created.

mod egress;
mod quic;
mod tcp;
mod tls;
mod tracker;

use std::io;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

pub use egress::{Egress, EgressBlocked, EgressGuard, InterfaceBinding, InterfaceInfo};
pub use quic::QuicSession;
pub use tcp::TcpConnector;
pub use tls::{TlsContext, TlsStream};
pub use tracker::{ConnectionInfo, ConnectionTracker, TrackedStream, TrackerStats, TrackingGuard};

/// Any bidirectional byte stream.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("egress blocked: {0}")]
    Blocked(#[from] EgressBlocked),
    #[error("no addresses to connect to")]
    NoAddresses,
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("connection failed: {0}")]
    Connect(#[source] io::Error),
    #[error("TLS handshake failed: {0}")]
    Tls(#[source] io::Error),
    #[error("QUIC connection failed: {0}")]
    Quic(String),
    #[error("could not load certificate authorities from {path}: {reason}")]
    CertificateAuthority { path: String, reason: String },
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
}

impl TransportError {
    /// Stable identifier, safe to show without revealing destinations.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Blocked(_) => "egress_blocked",
            Self::NoAddresses => "no_addresses",
            Self::Timeout(_) => "timeout",
            Self::Connect(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                "connection_refused"
            }
            Self::Connect(_) => "connect_failed",
            Self::Tls(_) => "tls_failed",
            Self::Quic(_) => "quic_failed",
            Self::CertificateAuthority { .. } | Self::TlsConfig(_) => "tls_config",
        }
    }
}
