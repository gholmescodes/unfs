use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use thiserror::Error;

/// A validated host: an IP address or a normalised (lower-case, punycode) name.
///
/// Because construction validates, a `Host` can be written into protocol
/// messages such as `CONNECT` requests without risk of header injection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

impl Host {
    pub fn parse(input: &str) -> Result<Self, TargetError> {
        // Accept bare IPv6 as well as the bracketed URL form.
        if let Ok(ip) = input.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        match url::Host::parse(input).map_err(|_| TargetError::InvalidHost)? {
            url::Host::Ipv4(ip) => Ok(Self::Ip(ip.into())),
            url::Host::Ipv6(ip) => Ok(Self::Ip(ip.into())),
            url::Host::Domain(name) => {
                let name = name.strip_suffix('.').unwrap_or(&name);
                let valid = !name.is_empty()
                    && name.len() <= 253
                    && name.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    });
                if valid {
                    Ok(Self::Name(name.to_owned()))
                } else {
                    Err(TargetError::InvalidHost)
                }
            }
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Name(name) => f.write_str(name),
        }
    }
}

/// A destination: host and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    host: Host,
    port: u16,
}

impl Target {
    pub fn new(host: &str, port: u16) -> Result<Self, TargetError> {
        Self::from_host(Host::parse(host)?, port)
    }

    pub fn from_host(host: Host, port: u16) -> Result<Self, TargetError> {
        if port == 0 {
            return Err(TargetError::InvalidPort);
        }
        Ok(Self { host, port })
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Formats as an authority: `name:443`, `192.0.2.1:443`, `[2001:db8::1]:443`.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            host => write!(f, "{host}:{}", self.port),
        }
    }
}

impl FromStr for Target {
    type Err = TargetError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (host, port) = value.rsplit_once(':').ok_or(TargetError::InvalidPort)?;
        if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
            return Err(TargetError::InvalidHost);
        }
        Self::new(host, port.parse().map_err(|_| TargetError::InvalidPort)?)
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    #[error("invalid host")]
    InvalidHost,
    #[error("missing or invalid port")]
    InvalidPort,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_and_formats() {
        for (input, expected) in [
            ("Example.COM:443", "example.com:443"),
            ("example.com.:80", "example.com:80"),
            ("bücher.example:80", "xn--bcher-kva.example:80"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
            ("192.0.2.1:1", "192.0.2.1:1"),
        ] {
            assert_eq!(input.parse::<Target>().unwrap().to_string(), expected);
        }
    }

    #[test]
    fn rejects_injection_and_malformed_input() {
        for input in [
            "a\r\nX-Evil: 1:80",
            "a b:80",
            "user@host:80",
            "host:0",
            "host:65536",
            "host",
            ":80",
            "2001:db8::1:443",
            "a..b:80",
        ] {
            assert!(input.parse::<Target>().is_err(), "{input:?}");
        }
    }
}
