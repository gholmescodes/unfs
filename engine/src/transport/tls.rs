use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::Host;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::{BoxedStream, TransportError};

pub type TlsStream = tokio_rustls::client::TlsStream<BoxedStream>;

/// Certificate trust and TLS client settings shared by HTTPS, DoT, DoH and
/// QUIC. Certificates are always verified; there is no way to turn that off.
///
/// Trust comes from the bundled Mozilla roots rather than the operating
/// system's verifier, because OS verifiers may fetch revocation data over
/// connections UNFS cannot route through the tunnel.
#[derive(Debug, Clone)]
pub struct TlsContext {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl TlsContext {
    /// Loads the bundled roots plus any extra PEM files.
    pub fn new(extra_ca_files: &[PathBuf]) -> Result<Self, TransportError> {
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        for path in extra_ca_files {
            let error = |reason: String| TransportError::CertificateAuthority {
                path: path.display().to_string(),
                reason,
            };
            let certificates = CertificateDer::pem_file_iter(path)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|e| error(e.to_string()))?;
            if certificates.is_empty() {
                return Err(error("no certificates found".into()));
            }
            for certificate in certificates {
                roots.add(certificate).map_err(|e| error(e.to_string()))?;
            }
        }
        Ok(Self {
            roots: Arc::new(roots),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        })
    }

    /// Builds a client configuration offering the given ALPN protocols.
    pub fn client_config(&self, alpn: &[&[u8]]) -> Result<ClientConfig, TransportError> {
        let mut config = ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| TransportError::TlsConfig(e.to_string()))?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        Ok(config)
    }

    /// Performs a TLS handshake over an existing stream, verifying that the
    /// certificate is valid for `host`.
    pub async fn connect(
        &self,
        stream: BoxedStream,
        host: &Host,
        alpn: &[&[u8]],
        limit: Duration,
    ) -> Result<TlsStream, TransportError> {
        let connector = TlsConnector::from(Arc::new(self.client_config(alpn)?));
        timeout(limit, connector.connect(server_name(host)?, stream))
            .await
            .map_err(|_| TransportError::Timeout("TLS handshake"))?
            .map_err(TransportError::Tls)
    }
}

fn server_name(host: &Host) -> Result<ServerName<'static>, TransportError> {
    match host {
        Host::Ip(ip) => Ok(ServerName::from(*ip)),
        Host::Name(name) => ServerName::try_from(name.clone())
            .map_err(|_| TransportError::TlsConfig("host is not a valid TLS server name".into())),
    }
}
