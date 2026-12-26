//! Engine configuration.
//!
//! Unknown fields are rejected so that a misspelt security option is an error
//! rather than being silently ignored. [`EngineConfig::validate`] checks
//! everything that can be checked without touching the network, and reports
//! every problem at once.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize, de};
use thiserror::Error;

use crate::{Host, SecretRef};

const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_LIST_LEN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineConfig {
    pub dns: DnsConfig,
    pub proxies: Vec<ProxyConfig>,
    pub routing: RoutingConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelConfig>,
    pub tls: TlsConfig,
    pub timeouts: TimeoutConfig,
    pub diagnostics: DiagnosticsConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    /// Tried in order; later entries are only used when earlier ones fail.
    pub resolvers: Vec<ResolverConfig>,
    /// Maximum number of cached names. Zero disables the cache.
    pub cache_size: usize,
    /// Allow failing over from an encrypted resolver to an unencrypted one.
    pub allow_plaintext_fallback: bool,
    /// How often to probe resolvers in the background. Zero disables probing;
    /// health is then learned from real queries only.
    pub health_check_interval_secs: u64,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            resolvers: vec![ResolverConfig {
                name: "system".into(),
                upstream: ResolverUpstream::System {},
            }],
            cache_size: 1024,
            allow_plaintext_fallback: false,
            health_check_interval_secs: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolverConfig {
    pub name: String,
    #[serde(flatten)]
    pub upstream: ResolverUpstream,
}

/// Resolver addresses must be IP addresses: looking up a resolver's own name
/// would need another, possibly unencrypted, resolver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResolverUpstream {
    /// The nameservers the operating system is configured with.
    System {},
    /// Plain DNS over UDP, retrying over TCP when a response is truncated.
    Udp {
        address: IpAddr,
        #[serde(default = "dns_port")]
        port: u16,
    },
    Tcp {
        address: IpAddr,
        #[serde(default = "dns_port")]
        port: u16,
    },
    /// DNS-over-TLS.
    Tls {
        address: IpAddr,
        #[serde(default = "dot_port")]
        port: u16,
        /// Name the server's certificate must be valid for.
        server_name: String,
    },
    /// DNS-over-HTTPS.
    Https {
        address: IpAddr,
        #[serde(default = "https_port")]
        port: u16,
        /// Name the server's certificate must be valid for.
        server_name: String,
        #[serde(default = "doh_path")]
        path: String,
    },
}

impl ResolverUpstream {
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::Tls { .. } | Self::Https { .. })
    }
}

fn dns_port() -> u16 {
    53
}
fn dot_port() -> u16 {
    853
}
fn https_port() -> u16 {
    443
}
fn doh_path() -> String {
    "/dns-query".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ProxyAuth>,
    /// Permit sending credentials to a non-loopback proxy without encryption.
    #[serde(default)]
    pub allow_plaintext_auth: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    /// HTTP proxy, reached over plain TCP.
    Http,
    /// HTTP proxy, reached over TLS.
    Https,
    /// SOCKS5 with proxy-side name resolution.
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyAuth {
    pub username: String,
    pub password_ref: SecretRef,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
    /// Evaluated in order; the first match decides.
    pub rules: Vec<RoutingRule>,
    /// Used when no rule matches. Tried in order.
    pub default: Vec<Outbound>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default: vec![Outbound::Direct],
        }
    }
}

/// A rule matches when every non-empty criterion matches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingRule {
    pub name: String,
    /// `example.com` matches that name only; `*.example.com` matches its
    /// subdomains only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Matches destinations given as IP addresses. Names are not resolved to
    /// evaluate this, because doing so would reveal them to a DNS server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    pub outbounds: Vec<Outbound>,
}

/// A way for traffic to leave the machine. Written as `direct`, `tunnel`,
/// `block`, `proxy:<name>` or `interface:<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Outbound {
    Direct,
    Tunnel,
    Block,
    Proxy(String),
    Interface(String),
}

impl fmt::Display for Outbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("direct"),
            Self::Tunnel => f.write_str("tunnel"),
            Self::Block => f.write_str("block"),
            Self::Proxy(name) => write!(f, "proxy:{name}"),
            Self::Interface(name) => write!(f, "interface:{name}"),
        }
    }
}

impl FromStr for Outbound {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.split_once(':') {
            None if value == "direct" => Ok(Self::Direct),
            None if value == "tunnel" => Ok(Self::Tunnel),
            None if value == "block" => Ok(Self::Block),
            Some(("proxy", name)) if !name.is_empty() => Ok(Self::Proxy(name.into())),
            Some(("interface", name)) if !name.is_empty() => Ok(Self::Interface(name.into())),
            _ => Err(
                "outbound must be `direct`, `tunnel`, `block`, `proxy:<name>` or `interface:<name>`",
            ),
        }
    }
}

impl Serialize for Outbound {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Outbound {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// Attaches to a tunnel interface that another program (WireGuard, OpenVPN, an
/// OS VPN client) creates and encrypts. UNFS supervises it and binds sockets to
/// it; it does not implement a VPN protocol.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// Interface name, for example `wg0` or `utun4`.
    pub interface: String,
    /// The interface must hold an address in this network to count as up.
    /// Recommended on macOS, where `utunN` names are assigned dynamically and
    /// may belong to an unrelated service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_network: Option<IpNet>,
    /// Send all traffic, DNS included, through the tunnel, and block
    /// everything while it is down.
    #[serde(default = "yes")]
    pub required: bool,
    #[serde(default = "tunnel_poll")]
    pub poll_interval_ms: u64,
}

fn yes() -> bool {
    true
}
fn tunnel_poll() -> u64 {
    2_000
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM files with certificate authorities to trust in addition to the
    /// bundled Mozilla root programme.
    pub extra_ca_files: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimeoutConfig {
    /// Limit for reaching a server over TCP or QUIC.
    pub connect_ms: u64,
    /// Limit for each TLS or proxy handshake.
    pub handshake_ms: u64,
    /// Limit for one query to one resolver.
    pub dns_ms: u64,
    /// Limit for a complete connectivity check.
    pub check_ms: u64,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect_ms: 10_000,
            handshake_ms: 10_000,
            dns_ms: 5_000,
            check_ms: 30_000,
        }
    }
}

impl TimeoutConfig {
    pub fn connect(&self) -> Duration {
        Duration::from_millis(self.connect_ms)
    }
    pub fn handshake(&self) -> Duration {
        Duration::from_millis(self.handshake_ms)
    }
    pub fn dns(&self) -> Duration {
        Duration::from_millis(self.dns_ms)
    }
    pub fn check(&self) -> Duration {
        Duration::from_millis(self.check_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiagnosticsConfig {
    /// How many recent events of each kind to keep in memory.
    pub history: usize,
    /// Include destination names and detailed error text in diagnostics.
    /// Off by default because it amounts to a browsing history.
    pub record_targets: bool,
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        Self {
            history: 100,
            record_targets: false,
        }
    }
}

/// One problem found in a configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigIssue {
    /// Where the problem is, for example `proxies[0].port`.
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
#[error("invalid configuration: {}", format_issues(.issues))]
pub struct ConfigError {
    pub issues: Vec<ConfigIssue>,
}

impl ConfigError {
    pub fn single(path: impl Into<String>, message: impl fmt::Display) -> Self {
        Self {
            issues: vec![ConfigIssue {
                path: path.into(),
                message: message.to_string(),
            }],
        }
    }
}

fn format_issues(issues: &[ConfigIssue]) -> String {
    issues
        .iter()
        .map(|issue| format!("{}: {}", issue.path, issue.message))
        .collect::<Vec<_>>()
        .join("; ")
}

#[derive(Default)]
struct Issues(Vec<ConfigIssue>);

impl Issues {
    fn check(&mut self, ok: bool, path: impl fmt::Display, message: impl fmt::Display) {
        if !ok {
            self.0.push(ConfigIssue {
                path: path.to_string(),
                message: message.to_string(),
            });
        }
    }

    fn range(&mut self, value: u64, min: u64, max: u64, path: &str) {
        self.check(
            (min..=max).contains(&value),
            path,
            format_args!("must be between {min} and {max}"),
        );
    }

    fn name<'a>(&mut self, name: &'a str, seen: &mut HashSet<&'a str>, path: &str) {
        self.check(
            is_identifier(name),
            path,
            "must be 1-64 letters, digits, `-` or `_`",
        );
        self.check(seen.insert(name), path, "is used more than once");
    }
}

fn is_identifier(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_interface_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && !name.bytes().any(|b| b == 0 || b == b'/' || b == b'\n')
}

fn is_dns_name(name: &str) -> bool {
    matches!(Host::parse(name), Ok(Host::Name(_)))
}

impl EngineConfig {
    /// Checks the whole configuration, reporting every problem found.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut issues = Issues::default();
        self.validate_dns(&mut issues);
        self.validate_proxies(&mut issues);
        self.validate_routing(&mut issues);
        if let Some(tunnel) = &self.tunnel {
            issues.check(
                is_interface_name(&tunnel.interface),
                "tunnel.interface",
                "is not a valid interface name",
            );
            issues.range(
                tunnel.poll_interval_ms,
                100,
                60_000,
                "tunnel.poll_interval_ms",
            );
        }
        let timeouts = &self.timeouts;
        for (value, path) in [
            (timeouts.connect_ms, "timeouts.connect_ms"),
            (timeouts.handshake_ms, "timeouts.handshake_ms"),
            (timeouts.dns_ms, "timeouts.dns_ms"),
            (timeouts.check_ms, "timeouts.check_ms"),
        ] {
            issues.range(value, 1, MAX_TIMEOUT_MS, path);
        }
        issues.range(
            self.diagnostics.history as u64,
            1,
            10_000,
            "diagnostics.history",
        );
        if issues.0.is_empty() {
            Ok(())
        } else {
            Err(ConfigError { issues: issues.0 })
        }
    }

    fn validate_dns(&self, issues: &mut Issues) {
        let dns = &self.dns;
        issues.check(
            (1..=16).contains(&dns.resolvers.len()),
            "dns.resolvers",
            "must list between 1 and 16 resolvers",
        );
        issues.range(dns.cache_size as u64, 0, 65_536, "dns.cache_size");
        issues.check(
            dns.health_check_interval_secs == 0
                || (5..=86_400).contains(&dns.health_check_interval_secs),
            "dns.health_check_interval_secs",
            "must be 0 (off) or between 5 and 86400",
        );
        let mut seen = HashSet::new();
        for (i, resolver) in dns.resolvers.iter().enumerate() {
            let path = format!("dns.resolvers[{i}]");
            issues.name(&resolver.name, &mut seen, &format!("{path}.name"));
            let (port, server_name) = match &resolver.upstream {
                ResolverUpstream::System {} => continue,
                ResolverUpstream::Udp { port, .. } | ResolverUpstream::Tcp { port, .. } => {
                    (*port, None)
                }
                ResolverUpstream::Tls {
                    port, server_name, ..
                } => (*port, Some(server_name)),
                ResolverUpstream::Https {
                    port,
                    server_name,
                    path: http_path,
                    ..
                } => {
                    issues.check(
                        http_path.starts_with('/')
                            && http_path.len() <= 1024
                            && http_path
                                .bytes()
                                .all(|b| b.is_ascii_graphic() && !b"?#{}\"<>\\".contains(&b)),
                        format_args!("{path}.path"),
                        "must be an absolute URL path without a query",
                    );
                    (*port, Some(server_name))
                }
            };
            issues.check(port != 0, format_args!("{path}.port"), "must not be 0");
            if let Some(name) = server_name {
                issues.check(
                    Host::parse(name).is_ok(),
                    format_args!("{path}.server_name"),
                    "is not a valid host name",
                );
            }
        }
        let encrypted = dns.resolvers.iter().any(|r| r.upstream.is_encrypted());
        let plaintext = dns.resolvers.iter().any(|r| !r.upstream.is_encrypted());
        issues.check(
            !(encrypted && plaintext) || dns.allow_plaintext_fallback,
            "dns.resolvers",
            "mixes encrypted and unencrypted resolvers, so a failure could expose queries; \
             set dns.allow_plaintext_fallback = true to accept this",
        );
    }

    fn validate_proxies(&self, issues: &mut Issues) {
        issues.check(
            self.proxies.len() <= 64,
            "proxies",
            "has more than 64 entries",
        );
        let mut seen = HashSet::new();
        for (i, proxy) in self.proxies.iter().enumerate() {
            let path = format!("proxies[{i}]");
            issues.name(&proxy.name, &mut seen, &format!("{path}.name"));
            issues.check(
                proxy.port != 0,
                format_args!("{path}.port"),
                "must not be 0",
            );
            let host = Host::parse(&proxy.host);
            issues.check(
                host.is_ok(),
                format_args!("{path}.host"),
                "is not a valid host name or IP address",
            );
            let Some(auth) = &proxy.auth else { continue };
            // RFC 1929 limits both fields to 255 bytes; RFC 7617 forbids a
            // colon in the user name.
            issues.check(
                (1..=255).contains(&auth.username.len())
                    && !auth.username.contains(|c: char| c.is_control())
                    && (proxy.protocol == ProxyProtocol::Socks5 || !auth.username.contains(':')),
                format_args!("{path}.auth.username"),
                "is not a valid proxy user name",
            );
            let loopback = matches!(&host, Ok(Host::Ip(ip)) if ip.is_loopback())
                || matches!(&host, Ok(Host::Name(name)) if name == "localhost");
            issues.check(
                loopback || proxy.protocol == ProxyProtocol::Https || proxy.allow_plaintext_auth,
                format_args!("{path}.auth"),
                "would be sent unencrypted; use protocol `https`, or set \
                 allow_plaintext_auth = true to accept this",
            );
        }
    }

    fn validate_routing(&self, issues: &mut Issues) {
        let routing = &self.routing;
        issues.check(
            routing.rules.len() <= MAX_LIST_LEN,
            "routing.rules",
            "has too many entries",
        );
        self.validate_outbounds(&routing.default, "routing.default", issues);
        let mut seen = HashSet::new();
        for (i, rule) in routing.rules.iter().enumerate() {
            let path = format!("routing.rules[{i}]");
            issues.name(&rule.name, &mut seen, &format!("{path}.name"));
            issues.check(
                !(rule.domains.is_empty() && rule.networks.is_empty() && rule.ports.is_empty()),
                &path,
                "matches nothing in particular; use routing.default instead",
            );
            issues.check(
                rule.domains.is_empty() || rule.networks.is_empty(),
                &path,
                "cannot combine domains and networks, since no destination is both",
            );
            for (j, domain) in rule.domains.iter().enumerate() {
                issues.check(
                    is_dns_name(domain.strip_prefix("*.").unwrap_or(domain)),
                    format_args!("{path}.domains[{j}]"),
                    "must be `example.com` or `*.example.com`",
                );
            }
            issues.check(
                !rule.ports.contains(&0),
                format_args!("{path}.ports"),
                "must not contain 0",
            );
            self.validate_outbounds(&rule.outbounds, &format!("{path}.outbounds"), issues);
        }
    }

    fn validate_outbounds(&self, outbounds: &[Outbound], path: &str, issues: &mut Issues) {
        issues.check(
            (1..=16).contains(&outbounds.len()),
            path,
            "must list between 1 and 16 outbounds",
        );
        issues.check(
            !outbounds.contains(&Outbound::Block) || outbounds.len() == 1,
            path,
            "`block` cannot be combined with other outbounds",
        );
        let mut seen = HashSet::new();
        for outbound in outbounds {
            issues.check(
                seen.insert(outbound),
                path,
                format_args!("lists `{outbound}` more than once"),
            );
            match outbound {
                Outbound::Proxy(name) => issues.check(
                    self.proxies.iter().any(|proxy| proxy.name == *name),
                    path,
                    format_args!("refers to unknown proxy `{name}`"),
                ),
                Outbound::Tunnel => issues.check(
                    self.tunnel.is_some(),
                    path,
                    "uses `tunnel`, but no [tunnel] is configured",
                ),
                Outbound::Interface(name) => {
                    issues.check(
                        is_interface_name(name),
                        path,
                        "contains an invalid interface name",
                    );
                    issues.check(
                        !self.tunnel.as_ref().is_some_and(|tunnel| tunnel.required),
                        path,
                        "cannot select an interface while the tunnel is required",
                    );
                }
                Outbound::Direct | Outbound::Block => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml: &str) -> EngineConfig {
        toml::from_str(toml).unwrap()
    }

    fn issue_paths(toml: &str) -> Vec<String> {
        match parse(toml).validate() {
            Ok(()) => Vec::new(),
            Err(error) => error.issues.into_iter().map(|issue| issue.path).collect(),
        }
    }

    const FULL: &str = r#"
        [dns]
        cache_size = 10
        [[dns.resolvers]]
        name = "doh"
        protocol = "https"
        address = "1.1.1.1"
        server_name = "cloudflare-dns.com"
        [[dns.resolvers]]
        name = "dot"
        protocol = "tls"
        address = "2606:4700:4700::1111"
        server_name = "cloudflare-dns.com"

        [[proxies]]
        name = "corp"
        protocol = "https"
        host = "proxy.example.com"
        port = 443
        auth = { username = "u", password_ref = "env:UNFS_SECRET_CORP" }

        [routing]
        default = ["proxy:corp", "direct"]
        [[routing.rules]]
        name = "ads"
        domains = ["ads.example", "*.ads.example"]
        outbounds = ["block"]

        [tunnel]
        interface = "wg0"
        expected_network = "10.0.0.0/8"
    "#;

    #[test]
    fn the_default_and_a_full_configuration_are_valid() {
        EngineConfig::default().validate().unwrap();
        let config = parse(FULL);
        config.validate().unwrap();
        assert!(config.tunnel.as_ref().unwrap().required);
        assert_eq!(config.routing.rules[0].outbounds, [Outbound::Block]);
    }

    #[test]
    fn json_round_trips() {
        let config = parse(FULL);
        let json = serde_json::to_string(&config).unwrap();
        assert_eq!(serde_json::from_str::<EngineConfig>(&json).unwrap(), config);
    }

    #[test]
    fn unknown_fields_are_rejected_everywhere() {
        for toml in [
            "nope = 1",
            "[dns]\nnope = 1",
            "[tunnel]\ninterface = 'wg0'\nrequird = true",
            "[[dns.resolvers]]\nname = 'x'\nprotocol = 'udp'\naddress = '1.1.1.1'\nserver_name = 'x'",
            "[[proxies]]\nname = 'a'\nprotocol = 'http'\nhost = 'h'\nport = 1\nauth = { username = 'u', password = 'p' }",
        ] {
            assert!(toml::from_str::<EngineConfig>(toml).is_err(), "{toml}");
        }
    }

    #[test]
    fn encrypted_dns_does_not_silently_fall_back_to_plaintext() {
        let resolvers = r#"
            [[dns.resolvers]]
            name = "doh"
            protocol = "https"
            address = "1.1.1.1"
            server_name = "x.example"
            [[dns.resolvers]]
            name = "plain"
            protocol = "udp"
            address = "1.1.1.1"
        "#;
        assert_eq!(issue_paths(resolvers), ["dns.resolvers"]);
        let accepted = format!("[dns]\nallow_plaintext_fallback = true\n{resolvers}");
        assert!(issue_paths(&accepted).is_empty());
    }

    #[test]
    fn plaintext_proxy_credentials_need_consent_unless_local() {
        let proxy = |host: &str, protocol: &str, extra: &str| {
            format!(
                "[[proxies]]\nname='p'\nprotocol='{protocol}'\nhost='{host}'\nport=1\n\
                 auth={{username='u',password_ref='env:UNFS_SECRET_P'}}\n{extra}"
            )
        };
        assert_eq!(
            issue_paths(&proxy("proxy.example", "socks5", "")),
            ["proxies[0].auth"]
        );
        assert!(issue_paths(&proxy("proxy.example", "https", "")).is_empty());
        assert!(issue_paths(&proxy("127.0.0.1", "http", "")).is_empty());
        let accepted = proxy("proxy.example", "http", "allow_plaintext_auth=true");
        assert!(issue_paths(&accepted).is_empty());
    }

    #[test]
    fn routing_references_and_combinations_are_checked() {
        assert_eq!(
            issue_paths("routing.default = ['proxy:missing']"),
            ["routing.default"]
        );
        assert_eq!(
            issue_paths("routing.default = ['tunnel']"),
            ["routing.default"]
        );
        assert_eq!(
            issue_paths("routing.default = ['block', 'direct']"),
            ["routing.default"]
        );
        assert_eq!(issue_paths("routing.default = []"), ["routing.default"]);
        assert_eq!(
            issue_paths("routing.default = ['interface:en0']\n[tunnel]\ninterface = 'wg0'"),
            ["routing.default"]
        );
        assert_eq!(
            issue_paths("[[routing.rules]]\nname = 'r'\noutbounds = ['direct']"),
            ["routing.rules[0]"]
        );
    }

    #[test]
    fn every_problem_is_reported_at_once() {
        let paths = issue_paths(
            "timeouts.connect_ms = 0\ndiagnostics.history = 0\ndns.cache_size = 9999999",
        );
        assert_eq!(
            paths,
            [
                "dns.cache_size",
                "timeouts.connect_ms",
                "diagnostics.history"
            ]
        );
    }
}
