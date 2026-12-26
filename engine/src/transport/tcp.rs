use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until, timeout};

use super::{Egress, TransportError};

/// How long to give one address before also trying the next (RFC 8305 §5).
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Opens TCP connections.
#[derive(Debug, Clone)]
pub struct TcpConnector {
    egress: Egress,
    timeout: Duration,
}

impl TcpConnector {
    pub fn new(egress: Egress, timeout: Duration) -> Self {
        Self { egress, timeout }
    }

    /// Connects to the first address that answers, racing them with staggered
    /// starts so that one broken address family does not stall the others.
    pub async fn connect(&self, addresses: &[SocketAddr]) -> Result<TcpStream, TransportError> {
        if addresses.is_empty() {
            return Err(TransportError::NoAddresses);
        }
        // Report a blocked egress as such, not as a failed connection.
        self.egress.binding()?;
        timeout(self.timeout, self.race(addresses))
            .await
            .map_err(|_| TransportError::Timeout("connecting"))?
    }

    async fn race(&self, addresses: &[SocketAddr]) -> Result<TcpStream, TransportError> {
        let mut waiting = interleave_families(addresses);
        let mut running = FuturesUnordered::new();
        let mut next_start = Instant::now();
        let mut last_error = None;
        loop {
            tokio::select! {
                biased;
                Some(result) = running.next(), if !running.is_empty() => match result {
                    Ok(stream) => return Ok(stream),
                    Err(error) => {
                        last_error = Some(error);
                        next_start = Instant::now();
                    }
                },
                () = sleep_until(next_start), if !waiting.is_empty() => {
                    if let Some(address) = waiting.pop_front() {
                        running.push(self.attempt(address));
                    }
                    next_start = Instant::now() + ATTEMPT_DELAY;
                }
                else => {
                    return Err(last_error.map_or(
                        TransportError::NoAddresses,
                        TransportError::Connect,
                    ));
                }
            }
        }
    }

    async fn attempt(&self, address: SocketAddr) -> std::io::Result<TcpStream> {
        self.egress.tcp_socket(address)?.connect(address).await
    }
}

/// Alternates address families, starting with IPv6 (RFC 8305 §4).
fn interleave_families(addresses: &[SocketAddr]) -> VecDeque<SocketAddr> {
    let (v6, v4): (Vec<_>, Vec<_>) = addresses.iter().copied().partition(SocketAddr::is_ipv6);
    let mut result = VecDeque::with_capacity(addresses.len());
    let (mut v6, mut v4) = (v6.into_iter(), v4.into_iter());
    while result.len() < addresses.len() {
        result.extend(v6.next());
        result.extend(v4.next());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn connector(egress: Egress) -> TcpConnector {
        TcpConnector::new(egress, Duration::from_secs(5))
    }

    /// An address on which nothing is listening.
    async fn closed_address() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    #[test]
    fn families_alternate() {
        let list: Vec<SocketAddr> = ["1.1.1.1:1", "2.2.2.2:1", "[::1]:1"]
            .map(|a| a.parse().unwrap())
            .into();
        let order: Vec<_> = interleave_families(&list).into();
        assert_eq!(order, [list[2], list[0], list[1]]);
    }

    #[tokio::test]
    async fn falls_through_to_a_working_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        let addresses = [closed_address().await, good];
        let stream = connector(Egress::System).connect(&addresses).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), good);
    }

    #[tokio::test]
    async fn reports_refusal_and_empty_input() {
        let connector = connector(Egress::System);
        let refused = connector.connect(&[closed_address().await]).await;
        assert_eq!(refused.unwrap_err().code(), "connection_refused");
        assert_eq!(
            connector.connect(&[]).await.unwrap_err().code(),
            "no_addresses"
        );
    }

    #[tokio::test]
    async fn a_blocked_egress_never_reaches_the_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let result = connector(Egress::Interface("unfs-missing0".into()))
            .connect(&[address])
            .await;
        assert_eq!(result.unwrap_err().code(), "egress_blocked");
        let accepted = timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(accepted.is_err(), "server must not see a connection");
    }
}
