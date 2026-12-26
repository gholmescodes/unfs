use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::Host;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, EndpointConfig, TokioRuntime};
use tokio::time::timeout;

use super::{Egress, TlsContext, TransportError};

/// An established QUIC connection together with the endpoint that drives it.
#[derive(Debug, Clone)]
pub struct QuicSession {
    // Held so the UDP socket lives exactly as long as the session.
    _endpoint: Endpoint,
    connection: quinn::Connection,
}

impl QuicSession {
    /// Connects to the first address that completes a handshake.
    pub async fn connect(
        egress: &Egress,
        tls: &TlsContext,
        addresses: &[SocketAddr],
        host: &Host,
        alpn: &[&[u8]],
        limit: Duration,
    ) -> Result<Self, TransportError> {
        egress.binding()?;
        let crypto = QuicClientConfig::try_from(tls.client_config(alpn)?)
            .map_err(|e| TransportError::TlsConfig(e.to_string()))?;
        let config = ClientConfig::new(Arc::new(crypto));
        let mut last_error = TransportError::NoAddresses;
        for &address in addresses {
            let attempt = Self::attempt(egress, address, host, config.clone());
            match timeout(limit, attempt).await {
                Ok(Ok(session)) => return Ok(session),
                Ok(Err(error)) => last_error = error,
                Err(_) => last_error = TransportError::Timeout("QUIC handshake"),
            }
        }
        Err(last_error)
    }

    async fn attempt(
        egress: &Egress,
        address: SocketAddr,
        host: &Host,
        config: ClientConfig,
    ) -> Result<Self, TransportError> {
        let local: SocketAddr = if address.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = egress.udp_socket(local).map_err(TransportError::Connect)?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )
        .map_err(TransportError::Connect)?;
        let connection = endpoint
            .connect_with(config, address, &host.to_string())
            .map_err(|e| TransportError::Quic(e.to_string()))?
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        Ok(Self {
            _endpoint: endpoint,
            connection,
        })
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }
}
