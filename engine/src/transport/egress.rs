use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::num::NonZeroU32;
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::net::TcpSocket;

/// Traffic may not leave right now. Callers must fail rather than try
/// another way out.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct EgressBlocked(pub String);

/// A network interface that sockets can be pinned to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceBinding {
    name: String,
    index: NonZeroU32,
}

/// Current state of a network interface.
#[derive(Debug, Clone)]
pub struct InterfaceInfo {
    pub binding: InterfaceBinding,
    pub addresses: Vec<IpAddr>,
}

impl InterfaceInfo {
    /// Finds an interface that is up and has at least one address.
    pub fn lookup(name: &str) -> Result<Self, EgressBlocked> {
        let entries: Vec<_> = if_addrs::get_if_addrs()
            .map_err(|e| EgressBlocked(format!("cannot list network interfaces: {e}")))?
            .into_iter()
            .filter(|entry| entry.name == name)
            .collect();
        let index = entries
            .iter()
            .find_map(|entry| entry.index)
            .and_then(NonZeroU32::new)
            .ok_or_else(|| {
                EgressBlocked(format!(
                    "interface `{name}` does not exist or has no address"
                ))
            })?;
        // Point-to-point tunnel interfaces commonly report an unknown state,
        // so only an explicit "down" counts as down.
        if entries
            .iter()
            .all(|entry| entry.oper_status == if_addrs::IfOperStatus::Down)
        {
            return Err(EgressBlocked(format!("interface `{name}` is down")));
        }
        Ok(Self {
            binding: InterfaceBinding {
                name: name.to_owned(),
                index,
            },
            addresses: entries.iter().map(|entry| entry.ip()).collect(),
        })
    }
}

impl InterfaceBinding {
    #[cfg(target_vendor = "apple")]
    fn apply(&self, socket: &Socket, domain: Domain) -> io::Result<()> {
        if domain == Domain::IPV4 {
            socket.bind_device_by_index_v4(Some(self.index))
        } else {
            socket.bind_device_by_index_v6(Some(self.index))
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn apply(&self, socket: &Socket, _domain: Domain) -> io::Result<()> {
        socket.bind_device(Some(self.name.as_bytes()))
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    fn apply(&self, _socket: &Socket, _domain: Domain) -> io::Result<()> {
        // Failing is deliberate: an unbound socket could bypass the tunnel.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "binding to an interface is not supported on this platform",
        ))
    }
}

/// Decides, each time a socket is opened, which interface it must use.
pub trait EgressGuard: Send + Sync {
    fn binding(&self) -> Result<InterfaceBinding, EgressBlocked>;
}

/// How sockets leave the machine.
#[derive(Clone, Default)]
pub enum Egress {
    /// Follow the operating system's routing table.
    #[default]
    System,
    /// Always use the named interface.
    Interface(String),
    /// Ask a guard (a supervised tunnel) for each socket.
    Guarded(Arc<dyn EgressGuard>),
}

impl fmt::Debug for Egress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System => f.write_str("System"),
            Self::Interface(name) => write!(f, "Interface({name})"),
            Self::Guarded(_) => f.write_str("Guarded"),
        }
    }
}

impl Egress {
    /// Returns the interface to use, `None` for the system default, or an
    /// error if traffic must not leave.
    pub fn binding(&self) -> Result<Option<InterfaceBinding>, EgressBlocked> {
        match self {
            Self::System => Ok(None),
            Self::Interface(name) => Ok(Some(InterfaceInfo::lookup(name)?.binding)),
            Self::Guarded(guard) => guard.binding().map(Some),
        }
    }

    fn socket(&self, addr: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
        let binding = self.binding().map_err(io::Error::other)?;
        let domain = Domain::for_address(addr);
        let socket = Socket::new(domain, kind, Some(protocol))?;
        socket.set_nonblocking(true)?;
        if let Some(binding) = binding {
            binding.apply(&socket, domain)?;
        }
        Ok(socket)
    }

    /// Creates an unconnected TCP socket suitable for reaching `remote`.
    pub fn tcp_socket(&self, remote: SocketAddr) -> io::Result<TcpSocket> {
        let socket = self.socket(remote, Type::STREAM, Protocol::TCP)?;
        socket.set_tcp_nodelay(true)?;
        Ok(TcpSocket::from_std_stream(socket.into()))
    }

    /// Creates a non-blocking UDP socket bound to `local`.
    pub fn udp_socket(&self, local: SocketAddr) -> io::Result<UdpSocket> {
        let socket = self.socket(local, Type::DGRAM, Protocol::UDP)?;
        socket.bind(&local.into())?;
        Ok(socket.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_interface_blocks_socket_creation() {
        let egress = Egress::Interface("unfs-missing0".into());
        assert!(egress.binding().is_err());
        assert!(egress.tcp_socket("127.0.0.1:1".parse().unwrap()).is_err());
        assert!(egress.udp_socket("127.0.0.1:0".parse().unwrap()).is_err());
    }
}
