//! Supervises an encrypted tunnel and guards against leaks around it.
//!
//! UNFS does not implement a VPN protocol. A [`TunnelBackend`] reports on a
//! tunnel provided by established software; the only backend so far,
//! [`InterfaceBackend`], attaches to a network interface that WireGuard,
//! OpenVPN or an OS VPN client has created.
//!
//! [`Tunnel`] implements [`EgressGuard`], so the backend is consulted for every
//! socket opened. A tunnel that has just gone down therefore blocks the next
//! connection immediately, without waiting for the monitor to notice.

use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::config::TunnelConfig;
use crate::transport::{EgressBlocked, EgressGuard, InterfaceBinding, InterfaceInfo};

/// A source of truth about one tunnel.
pub trait TunnelBackend: Send + Sync {
    /// Returns the tunnel's interface if traffic may use it right now.
    fn probe(&self) -> Result<InterfaceInfo, EgressBlocked>;
}

/// Uses an existing network interface.
#[derive(Debug, Clone)]
pub struct InterfaceBackend {
    interface: String,
    expected_network: Option<IpNet>,
}

impl TunnelBackend for InterfaceBackend {
    fn probe(&self) -> Result<InterfaceInfo, EgressBlocked> {
        let info = InterfaceInfo::lookup(&self.interface)?;
        if let Some(network) = &self.expected_network
            && !info.addresses.iter().any(|ip| network.contains(ip))
        {
            return Err(EgressBlocked(format!(
                "interface `{}` has no address in {network}, so it is not the expected tunnel",
                self.interface
            )));
        }
        Ok(info)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TunnelStatus {
    pub interface: String,
    pub required: bool,
    /// The interface exists, is up and has the expected address. This does not
    /// prove that the remote end is reachable.
    pub up: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub struct Tunnel {
    interface: String,
    required: bool,
    poll_interval: Duration,
    backend: Box<dyn TunnelBackend>,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("interface", &self.interface)
            .field("required", &self.required)
            .finish_non_exhaustive()
    }
}

impl Tunnel {
    pub fn new(config: &TunnelConfig) -> Self {
        let backend = InterfaceBackend {
            interface: config.interface.clone(),
            expected_network: config.expected_network,
        };
        Self::with_backend(config, Box::new(backend))
    }

    pub fn with_backend(config: &TunnelConfig, backend: Box<dyn TunnelBackend>) -> Self {
        Self {
            interface: config.interface.clone(),
            required: config.required,
            poll_interval: Duration::from_millis(config.poll_interval_ms),
            backend,
        }
    }

    pub fn required(&self) -> bool {
        self.required
    }

    pub fn status(&self) -> TunnelStatus {
        let (up, addresses, reason) = match self.backend.probe() {
            Ok(info) => (true, info.addresses, None),
            Err(blocked) => (false, Vec::new(), Some(blocked.0)),
        };
        TunnelStatus {
            interface: self.interface.clone(),
            required: self.required,
            up,
            addresses,
            reason,
        }
    }

    /// Reports the initial state and every later change until cancelled. Leak
    /// protection does not depend on this running.
    pub async fn monitor(
        &self,
        cancel: CancellationToken,
        mut on_change: impl FnMut(&TunnelStatus),
    ) {
        let mut previous = None;
        let mut ticks = tokio::time::interval(self.poll_interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        while cancel.run_until_cancelled(ticks.tick()).await.is_some() {
            let status = self.status();
            if previous.as_ref() != Some(&status) {
                on_change(&status);
                previous = Some(status);
            }
        }
    }
}

impl EgressGuard for Tunnel {
    fn binding(&self) -> Result<InterfaceBinding, EgressBlocked> {
        self.backend
            .probe()
            .map(|info| info.binding)
            .map_err(|blocked| EgressBlocked(format!("tunnel is down: {blocked}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    fn loopback() -> InterfaceInfo {
        let name = if_addrs::get_if_addrs()
            .unwrap()
            .into_iter()
            .find(if_addrs::Interface::is_loopback)
            .unwrap()
            .name;
        InterfaceInfo::lookup(&name).unwrap()
    }

    struct Switch(Arc<AtomicBool>);

    impl TunnelBackend for Switch {
        fn probe(&self) -> Result<InterfaceInfo, EgressBlocked> {
            if self.0.load(Ordering::SeqCst) {
                Ok(loopback())
            } else {
                Err(EgressBlocked("switched off".into()))
            }
        }
    }

    fn config() -> TunnelConfig {
        toml::from_str("interface = 'test'\npoll_interval_ms = 100").unwrap()
    }

    #[test]
    fn the_guard_reacts_immediately() {
        let up = Arc::new(AtomicBool::new(true));
        let tunnel = Tunnel::with_backend(&config(), Box::new(Switch(up.clone())));
        assert!(tunnel.binding().is_ok());
        up.store(false, Ordering::SeqCst);
        assert!(tunnel.binding().is_err());
    }

    #[test]
    fn an_interface_with_the_wrong_address_is_not_the_tunnel() {
        let mut backend = InterfaceBackend {
            interface: loopback_name(),
            expected_network: Some("127.0.0.0/8".parse().unwrap()),
        };
        assert!(backend.probe().is_ok());
        backend.expected_network = Some("10.99.0.0/16".parse().unwrap());
        assert!(backend.probe().is_err());
    }

    fn loopback_name() -> String {
        if_addrs::get_if_addrs()
            .unwrap()
            .into_iter()
            .find(if_addrs::Interface::is_loopback)
            .unwrap()
            .name
    }

    #[tokio::test]
    async fn the_monitor_reports_transitions_and_stops() {
        let up = Arc::new(AtomicBool::new(false));
        let tunnel = Arc::new(Tunnel::with_backend(
            &config(),
            Box::new(Switch(up.clone())),
        ));
        let cancel = CancellationToken::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn({
            let (tunnel, cancel, seen) = (tunnel, cancel.clone(), seen.clone());
            async move {
                tunnel
                    .monitor(cancel, |status| seen.lock().unwrap().push(status.up))
                    .await;
            }
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        up.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(250)).await;
        cancel.cancel();
        task.await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [false, true]);
    }
}
