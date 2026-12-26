//! Decides which outbounds may carry a connection, and in what order.
//!
//! Failover only ever moves between outbounds listed for the matching rule.
//! There is no implicit fallback to a direct connection.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use thiserror::Error;

use crate::config::{Outbound, RoutingConfig, RoutingRule};
use crate::{Host, Target};

const UNHEALTHY_AFTER: u32 = 2;
const COOLDOWN: Duration = Duration::from_secs(30);

/// What a connection needs from an outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    /// Supported proxies carry TCP only, so QUIC cannot use them.
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Name of the rule that matched, or `None` for the default route.
    pub rule: Option<String>,
    /// In the order they should be tried. Never empty.
    pub outbounds: Vec<Outbound>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RoutingError {
    #[error("blocked by a routing rule")]
    Blocked,
    #[error("no configured route for this destination can carry QUIC")]
    NoUdpRoute,
}

impl RoutingError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Blocked => "blocked_by_rule",
            Self::NoUdpRoute => "no_udp_route",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OutboundHealth {
    pub outbound: Outbound,
    pub healthy: bool,
    pub consecutive_failures: u32,
}

#[derive(Debug)]
struct Failures {
    consecutive: u32,
    last: Instant,
}

impl Failures {
    fn healthy(&self) -> bool {
        self.consecutive < UNHEALTHY_AFTER || self.last.elapsed() >= COOLDOWN
    }
}

#[derive(Debug)]
pub struct Router {
    config: RoutingConfig,
    failures: Mutex<HashMap<Outbound, Failures>>,
}

impl Router {
    /// `config` must already have been validated.
    pub fn new(config: RoutingConfig) -> Self {
        Self {
            config,
            failures: Mutex::default(),
        }
    }

    pub fn plan(&self, target: &Target, transport: Transport) -> Result<Plan, RoutingError> {
        let rule = self.config.rules.iter().find(|rule| matches(rule, target));
        let outbounds = rule.map_or(&self.config.default, |rule| &rule.outbounds);
        if outbounds.contains(&Outbound::Block) {
            return Err(RoutingError::Blocked);
        }
        let failures = self.failures();
        let (healthy, unhealthy): (Vec<_>, Vec<_>) = outbounds
            .iter()
            .filter(|outbound| {
                transport == Transport::Tcp || !matches!(outbound, Outbound::Proxy(_))
            })
            .cloned()
            .partition(|outbound| failures.get(outbound).is_none_or(Failures::healthy));
        let outbounds: Vec<_> = healthy.into_iter().chain(unhealthy).collect();
        if outbounds.is_empty() {
            return Err(RoutingError::NoUdpRoute);
        }
        Ok(Plan {
            rule: rule.map(|rule| rule.name.clone()),
            outbounds,
        })
    }

    pub fn report_success(&self, outbound: &Outbound) {
        self.failures().remove(outbound);
    }

    /// Records that the outbound itself failed. Do not call this when only the
    /// destination was at fault.
    pub fn report_failure(&self, outbound: &Outbound) {
        let mut failures = self.failures();
        let entry = failures.entry(outbound.clone()).or_insert(Failures {
            consecutive: 0,
            last: Instant::now(),
        });
        entry.consecutive = entry.consecutive.saturating_add(1);
        entry.last = Instant::now();
    }

    /// Health of every outbound the configuration mentions.
    pub fn health(&self) -> Vec<OutboundHealth> {
        let failures = self.failures();
        let mut result: Vec<OutboundHealth> = Vec::new();
        let rules = self.config.rules.iter().flat_map(|rule| &rule.outbounds);
        for outbound in self.config.default.iter().chain(rules) {
            if *outbound == Outbound::Block || result.iter().any(|h| h.outbound == *outbound) {
                continue;
            }
            let entry = failures.get(outbound);
            result.push(OutboundHealth {
                outbound: outbound.clone(),
                healthy: entry.is_none_or(Failures::healthy),
                consecutive_failures: entry.map_or(0, |entry| entry.consecutive),
            });
        }
        result
    }

    fn failures(&self) -> MutexGuard<'_, HashMap<Outbound, Failures>> {
        self.failures.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn matches(rule: &RoutingRule, target: &Target) -> bool {
    let host_matches = match target.host() {
        _ if rule.domains.is_empty() && rule.networks.is_empty() => true,
        Host::Name(name) => rule
            .domains
            .iter()
            .any(|pattern| domain_matches(pattern, name)),
        Host::Ip(ip) => {
            // `::ffff:10.0.0.1` reaches 10.0.0.1, so it must match its rules.
            let ip = ip.to_canonical();
            rule.networks.iter().any(|network| network.contains(&ip))
        }
    };
    host_matches && (rule.ports.is_empty() || rule.ports.contains(&target.port()))
}

fn domain_matches(pattern: &str, name: &str) -> bool {
    // Normalise the pattern the same way target names are.
    let (suffix, subdomains) = match pattern.strip_prefix("*.") {
        Some(suffix) => (suffix, true),
        None => (pattern, false),
    };
    let Ok(Host::Name(suffix)) = Host::parse(suffix) else {
        return false;
    };
    if subdomains {
        name.strip_suffix(suffix.as_str())
            .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.'))
    } else {
        name == suffix
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn router(toml: &str) -> Router {
        Router::new(toml::from_str(toml).unwrap())
    }

    fn rule_for(router: &Router, target: &str) -> Option<String> {
        router
            .plan(&target.parse().unwrap(), Transport::Tcp)
            .unwrap()
            .rule
    }

    #[test]
    fn rules_match_by_domain_network_and_port() {
        let router = router(
            r#"
            [[rules]]
            name = "exact"
            domains = ["Example.com"]
            outbounds = ["direct"]
            [[rules]]
            name = "sub"
            domains = ["*.example.com"]
            ports = [443]
            outbounds = ["direct"]
            [[rules]]
            name = "net"
            networks = ["10.0.0.0/8"]
            outbounds = ["direct"]
            "#,
        );
        for (target, rule) in [
            ("example.com:1", Some("exact")),
            ("a.b.example.com:443", Some("sub")),
            ("a.example.com:80", None),
            ("notexample.com:443", None),
            ("10.1.2.3:1", Some("net")),
            ("[::ffff:10.1.2.3]:1", Some("net")),
            ("11.1.2.3:1", None),
        ] {
            assert_eq!(rule_for(&router, target).as_deref(), rule, "{target}");
        }
    }

    #[test]
    fn blocking_and_quic_restrictions() {
        let router = router(
            r#"
            default = ["proxy:p"]
            [[rules]]
            name = "ads"
            domains = ["ads.example"]
            outbounds = ["block"]
            "#,
        );
        let plan = |target: &str, transport| router.plan(&target.parse().unwrap(), transport);
        assert_eq!(
            plan("ads.example:443", Transport::Tcp),
            Err(RoutingError::Blocked)
        );
        // QUIC must fail rather than quietly bypass the proxy.
        assert_eq!(
            plan("x.example:443", Transport::Udp),
            Err(RoutingError::NoUdpRoute)
        );
    }

    #[test]
    fn failing_outbounds_are_tried_last_until_they_recover() {
        let router = router("default = ['proxy:a', 'proxy:b']");
        let first = || {
            router
                .plan(&"x.example:1".parse().unwrap(), Transport::Tcp)
                .unwrap()
                .outbounds[0]
                .to_string()
        };
        let a = Outbound::Proxy("a".into());
        router.report_failure(&a);
        assert_eq!(first(), "proxy:a");
        router.report_failure(&a);
        assert_eq!(first(), "proxy:b");
        assert!(!router.health()[0].healthy);
        router.report_success(&a);
        assert_eq!(first(), "proxy:a");
    }
}
