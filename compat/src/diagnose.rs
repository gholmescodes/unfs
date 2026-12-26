//! Works out where a failure comes from.
//!
//! [`observe`] gathers facts about one URL. [`diagnose`] interprets them. Both
//! are careful about certainty: from one device alone, filtering on the device
//! and filtering on the network usually look the same. [`attribute`] separates
//! them by comparing runs from different devices or networks.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio_rustls::TlsConnector;
use unfs::dns::Source;
use unfs::{Engine, EngineError, Host, Target};
use url::Url;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::report::ErrorDetail;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Nothing failed.
    None,
    DnsResolution,
    DeviceFiltering,
    NetworkFiltering,
    TlsFailure,
    BrowserRestriction,
    Connectivity,
    /// Something is wrong, but the evidence does not say where.
    Undetermined,
}

impl Origin {
    pub fn title(self) -> &'static str {
        match self {
            Self::None => "no failure",
            Self::DnsResolution => "DNS resolution",
            Self::DeviceFiltering => "device-level filtering",
            Self::NetworkFiltering => "network-level filtering",
            Self::TlsFailure => "TLS connection failure",
            Self::BrowserRestriction => "browser-level restriction",
            Self::Connectivity => "ordinary network connectivity",
            Self::Undetermined => "undetermined",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn title(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diagnosis {
    pub origin: Origin,
    pub confidence: Confidence,
    pub evidence: Vec<String>,
    pub next_step: String,
}

impl Diagnosis {
    fn new(
        origin: Origin,
        confidence: Confidence,
        evidence: impl Into<String>,
        next_step: &str,
    ) -> Self {
        Self {
            origin,
            confidence,
            evidence: vec![evidence.into()],
            next_step: next_step.into(),
        }
    }
}

/// Text that identifies a filter's response, and what it says about where the
/// filter is.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sign {
    /// Matched without regard to case.
    pub contains: String,
    pub indicates: Origin,
}

/// How to recognise a filter's responses.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Signs {
    /// Looked for in the names and issuer of the server's certificate.
    pub certificate: Vec<Sign>,
    /// Looked for in the host a response redirects to.
    pub redirect_host: Vec<Sign>,
    /// Looked for in the response body.
    pub body: Vec<Sign>,
    /// Addresses that DNS filters give instead of the real one.
    pub sinkholes: Vec<IpAddr>,
}

fn find<'a>(signs: &'a [Sign], text: &str) -> Option<&'a Sign> {
    let text = text.to_lowercase();
    signs
        .iter()
        .find(|sign| text.contains(&sign.contains.to_lowercase()))
}

/// What the user saw when opening the same URL in the managed browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserResult {
    #[default]
    NotTested,
    Works,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
}

/// Facts about one URL.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Observation {
    /// Empty if resolution failed.
    pub addresses: Vec<IpAddr>,
    pub resolver: Option<String>,
    /// The URL names an address directly, or is a localhost name.
    pub no_dns_needed: bool,
    pub dns_ms: Option<f64>,
    pub connect_ms: Option<f64>,
    pub http_status: Option<u16>,
    pub redirect_host: Option<String>,
    /// Only collected when TLS failed.
    pub certificate: Option<CertificateInfo>,
    /// A configured sign that the response matched.
    pub matched_sign: Option<Sign>,
    pub total_ms: Option<f64>,
    pub error: Option<ErrorDetail>,
}

impl Observation {
    pub fn reached(&self) -> bool {
        self.error.is_none() && self.matched_sign.is_none()
    }
}

/// Resolves and fetches `url` with the engine, noting what happens.
pub async fn observe(engine: &Engine, url: &str, signs: &Signs) -> Observation {
    let mut seen = Observation::default();
    let target = Url::parse(url).ok().and_then(|url| {
        let port = url.port_or_known_default()?;
        Target::new(url.host_str()?, port).ok()
    });
    let Some(target) = target else {
        seen.error = Some(ErrorDetail {
            code: "invalid_url".into(),
            detail: "not an http:// or https:// URL".into(),
        });
        return seen;
    };
    match engine.resolve(target.host()).await {
        Ok(found) => {
            seen.no_dns_needed = matches!(found.source, Source::Literal | Source::Loopback);
            seen.addresses = found.addresses;
            seen.resolver = found.resolver;
            seen.dns_ms = Some(found.duration_ms);
        }
        Err(error) => {
            seen.error = Some(engine_error(&error));
            return seen;
        }
    }
    match engine.get(url).await {
        Ok(response) => {
            seen.http_status = Some(response.status);
            seen.connect_ms = Some(response.timings.connect_ms);
            seen.total_ms = Some(response.timings.total_ms);
            seen.redirect_host = response
                .headers
                .get("location")
                .and_then(|value| value.to_str().ok())
                .and_then(|location| Url::parse(url).ok()?.join(location).ok())
                .and_then(|location| location.host_str().map(str::to_owned));
            seen.matched_sign = seen
                .redirect_host
                .as_deref()
                .and_then(|host| find(&signs.redirect_host, host))
                .or_else(|| find(&signs.body, &String::from_utf8_lossy(&response.body)))
                .cloned();
        }
        Err(error) => {
            seen.error = Some(ErrorDetail {
                code: error.code().into(),
                detail: error.to_string(),
            });
            if error.code() == "tls_failed" {
                seen.certificate = presented_certificate(engine, &target).await;
                seen.matched_sign = seen.certificate.as_ref().and_then(|certificate| {
                    let names = certificate.names.join(" ");
                    let text = format!("{} {} {names}", certificate.subject, certificate.issuer);
                    find(&signs.certificate, &text).cloned()
                });
            }
        }
    }
    seen
}

fn engine_error(error: &EngineError) -> ErrorDetail {
    ErrorDetail {
        code: error.code().into(),
        detail: error.to_string(),
    }
}

/// Interprets an observation. `controls_work` says whether sites known to be
/// allowed could be reached.
pub fn diagnose(
    seen: &Observation,
    signs: &Signs,
    controls_work: bool,
    browser: BrowserResult,
) -> Diagnosis {
    use Confidence::{High, Low, Medium};
    const ASK: &str = "Ask the administrator of the filter whether this site should be allowed.";
    const COMPARE: &str = "Run the same profile on another authorized device and use \
                           `unfs-compat compare` to separate device from network causes.";

    if let Some(sign) = &seen.matched_sign {
        let evidence = format!(
            "the response matches a known filter: it contains \"{}\"",
            sign.contains
        );
        return match sign.indicates {
            Origin::None | Origin::Undetermined => {
                Diagnosis::new(Origin::Undetermined, Medium, evidence, COMPARE)
            }
            origin => Diagnosis::new(origin, High, evidence, ASK),
        };
    }
    let sinkhole = seen
        .addresses
        .iter()
        .find(|address| signs.sinkholes.contains(address));
    if let (Some(address), false) = (sinkhole, seen.no_dns_needed) {
        let evidence = format!("DNS answered {address}, which DNS filters use for blocked names");
        return Diagnosis::new(Origin::DnsResolution, High, evidence, ASK);
    }
    let Some(error) = &seen.error else {
        return diagnose_reached(seen, browser);
    };
    if !controls_work {
        return Diagnosis::new(
            Origin::Connectivity,
            Medium,
            "sites that should always work are failing too",
            "Check the network connection, then repeat the test.",
        );
    }
    match error.code.as_str() {
        "dns_not_found" => Diagnosis::new(
            Origin::DnsResolution,
            Medium,
            "DNS says the name does not exist; a DNS filter can answer this way, and so can a \
             misspelt or retired name",
            "Check that the name exists on an unfiltered, authorized network.",
        ),
        "dns_failed" => Diagnosis::new(
            Origin::DnsResolution,
            High,
            format!("DNS did not give a usable answer: {}", error.detail),
            "Check the DNS servers this device is configured to use.",
        ),
        "tls_failed" => {
            let mut diagnosis = Diagnosis::new(
                Origin::TlsFailure,
                Medium,
                error.detail.clone(),
                "If this network or device inspects TLS, ask its administrator for the inspection \
                 CA certificate and pass it with --ca-file. Otherwise the site's certificate is \
                 at fault. Do not disable certificate checks.",
            );
            if let Some(certificate) = &seen.certificate {
                diagnosis.evidence.push(format!(
                    "the certificate was issued by \"{}\"; an organization's own name here \
                     suggests TLS inspection",
                    certificate.issuer
                ));
            }
            diagnosis
        }
        "connection_refused" | "connect_failed" | "timeout" | "http_failed" => Diagnosis::new(
            Origin::Undetermined,
            Low,
            format!(
                "other sites work, but this connection failed ({}); a filter can cause this, and \
                 so can a server that is down",
                error.code
            ),
            COMPARE,
        ),
        code => Diagnosis::new(
            Origin::Undetermined,
            Low,
            format!("unexpected error: {code}"),
            COMPARE,
        ),
    }
}

fn diagnose_reached(seen: &Observation, browser: BrowserResult) -> Diagnosis {
    if browser == BrowserResult::Blocked {
        return Diagnosis::new(
            Origin::BrowserRestriction,
            Confidence::High,
            "UNFS reached the site, but the managed browser did not; browser policies and \
             extensions apply only inside the browser",
            "The restriction does not cover applications using UNFS. Report this to the \
             administrator, so they can decide how those applications should be managed.",
        );
    }
    match seen.http_status {
        Some(status @ (403 | 451)) => Diagnosis::new(
            Origin::Undetermined,
            Confidence::Low,
            format!("the response was HTTP {status}, which either the site or a filter may send"),
            "Look at the response in a browser. If it is a filter's block page, add its text to \
             the profile.",
        ),
        _ => Diagnosis::new(
            Origin::None,
            Confidence::High,
            "the site was reached and the response matches no known filter",
            "None.",
        ),
    }
}

/// Compares what happened to one URL on a managed device with an authorized
/// unmanaged device on the same network and, if available, a device on another
/// network.
pub fn attribute(
    managed: &Diagnosis,
    same_network: &Diagnosis,
    other_network: Option<&Diagnosis>,
) -> Diagnosis {
    use Confidence::{Low, Medium};
    let works = |diagnosis: &Diagnosis| {
        matches!(diagnosis.origin, Origin::None | Origin::BrowserRestriction)
    };
    if works(managed) {
        return managed.clone();
    }
    if works(same_network) {
        let mut result = Diagnosis::new(
            Origin::DeviceFiltering,
            Medium,
            "it fails on the managed device, but works on another device on the same network",
            "Review the filtering software and policies on the managed device with its \
             administrator.",
        );
        result.evidence.extend(managed.evidence.iter().cloned());
        return result;
    }
    let mut result = match other_network {
        None => Diagnosis::new(
            Origin::Undetermined,
            Low,
            "it fails on both devices on this network, so the network or the site itself is the \
             cause",
            "Repeat the run on a different authorized network to tell which.",
        ),
        Some(other) if works(other) => Diagnosis::new(
            Origin::NetworkFiltering,
            Medium,
            "it fails on both devices on this network, but works on another network",
            "Review the network's DNS, firewall or proxy filtering with its administrator.",
        ),
        Some(_) => Diagnosis::new(
            Origin::Connectivity,
            Medium,
            "it fails on every device and network tested, so the site is probably unavailable",
            "Check whether the site is working, then repeat the test.",
        ),
    };
    result.evidence.extend(managed.evidence.iter().cloned());
    result
}

/// Reads the certificate a server presents. The connection is always abandoned
/// during the handshake, so no data is ever sent over an unverified connection.
async fn presented_certificate(engine: &Engine, target: &Target) -> Option<CertificateInfo> {
    let recorder = Arc::new(Recorder {
        certificate: Mutex::default(),
        schemes: rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes(),
    });
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    let name = match target.host() {
        Host::Ip(ip) => ServerName::from(*ip),
        Host::Name(name) => ServerName::try_from(name.clone()).ok()?,
    };
    let stream = engine.connect(target).await.ok()?;
    let handshake = TlsConnector::from(Arc::new(config)).connect(name, stream);
    let _ = tokio::time::timeout(Duration::from_secs(10), handshake).await;
    let der = recorder
        .certificate
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()?;
    let (_, certificate) = X509Certificate::from_der(&der).ok()?;
    let names = certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| &extension.value.general_names)
        .into_iter()
        .flatten()
        .filter_map(|name| match name {
            GeneralName::DNSName(name) => Some((*name).to_owned()),
            _ => None,
        })
        .collect();
    Some(CertificateInfo {
        subject: certificate.subject().to_string(),
        issuer: certificate.issuer().to_string(),
        names,
    })
}

/// Records the certificate, then refuses it unconditionally.
#[derive(Debug)]
struct Recorder {
    certificate: Mutex<Option<Vec<u8>>>,
    schemes: Vec<SignatureScheme>,
}

const REFUSED: rustls::Error =
    rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure);

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self
            .certificate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(certificate.to_vec());
        Err(REFUSED)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(REFUSED)
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(REFUSED)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(code: &str) -> Observation {
        Observation {
            error: Some(ErrorDetail {
                code: code.into(),
                detail: String::new(),
            }),
            ..Observation::default()
        }
    }

    fn origin(seen: &Observation, controls_work: bool, browser: BrowserResult) -> Origin {
        diagnose(seen, &Signs::default(), controls_work, browser).origin
    }

    #[test]
    fn failures_are_blamed_on_the_network_when_nothing_works() {
        let seen = failed("timeout");
        assert_eq!(
            origin(&seen, false, BrowserResult::NotTested),
            Origin::Connectivity
        );
        assert_eq!(
            origin(&seen, true, BrowserResult::NotTested),
            Origin::Undetermined
        );
    }

    #[test]
    fn a_site_only_the_browser_blocks_is_a_browser_restriction() {
        let seen = Observation {
            http_status: Some(200),
            ..Observation::default()
        };
        assert_eq!(
            origin(&seen, true, BrowserResult::Blocked),
            Origin::BrowserRestriction
        );
        assert_eq!(origin(&seen, true, BrowserResult::Works), Origin::None);
    }

    #[test]
    fn comparing_runs_separates_device_network_and_outage() {
        let ok = diagnose(
            &Observation::default(),
            &Signs::default(),
            true,
            BrowserResult::NotTested,
        );
        let bad = diagnose(
            &failed("connection_refused"),
            &Signs::default(),
            true,
            BrowserResult::NotTested,
        );
        for (same, other, expected) in [
            (&ok, None, Origin::DeviceFiltering),
            (&bad, None, Origin::Undetermined),
            (&bad, Some(&ok), Origin::NetworkFiltering),
            (&bad, Some(&bad), Origin::Connectivity),
        ] {
            assert_eq!(attribute(&bad, same, other).origin, expected);
        }
        assert_eq!(attribute(&ok, &bad, None).origin, Origin::None);
    }
}
