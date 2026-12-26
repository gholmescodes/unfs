#![allow(clippy::unwrap_used)] // Test helpers may panic.

mod common;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use unfs::{CheckError, Engine, EngineError, Target};

fn basic_auth() -> String {
    use base64::Engine as _;
    let pair = format!("{USER}:{PASSWORD}");
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair)
    )
}

fn target(value: &str) -> Target {
    value.parse().unwrap()
}

/// Routes everything through proxy `p`, with a DNS resolver that must never be
/// contacted.
async fn through(proxy: &str) -> (Engine, UdpSocket) {
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = dns.local_addr().unwrap().port();
    let config = format!(
        "routing.default = ['proxy:p']\n{proxy}{}",
        resolver("watched", "udp", port, "")
    );
    (start(&config), dns)
}

fn assert_no_dns(dns: &UdpSocket) {
    assert!(dns.try_recv(&mut [0; 512]).is_err(), "name leaked to DNS");
}

async fn assert_echoes(engine: &Engine, destination: &str) {
    let mut connection = engine.connect(&target(destination)).await.unwrap();
    connection.write_all(b"ping").await.unwrap();
    let mut reply = [0; 4];
    connection.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
}

#[tokio::test]
async fn http_connect_tunnels_with_and_without_authentication() {
    for auth in [None, Some(basic_auth())] {
        let (address, log) = http_proxy(echo().await, auth.clone(), None).await;
        let secret = auth.as_ref().map(|_| "good");
        let (engine, dns) = through(&proxy("p", "http", address, secret)).await;
        assert_echoes(&engine, "only-the-proxy-knows.test:443").await;
        let head = &entries(&log)[0];
        assert!(head.starts_with("CONNECT only-the-proxy-knows.test:443 HTTP/1.1\r\n"));
        assert_eq!(head.contains("Proxy-Authorization"), auth.is_some());
        assert_no_dns(&dns);
    }
}

#[tokio::test]
async fn https_proxies_are_reached_over_verified_tls() {
    let tls = TestTls::new(&["127.0.0.1"]);
    let (address, log) = http_proxy(echo().await, Some(basic_auth()), Some(&tls)).await;
    let entry = proxy("p", "https", address, Some("good"));
    let (engine, _dns) = through(&(tls.trust() + &entry)).await;
    assert_echoes(&engine, "x.test:443").await;
    assert_eq!(entries(&log).len(), 1);

    // Without trusting the authority, credentials must never be sent.
    let (engine, _dns) = through(&entry).await;
    let error = engine.connect(&target("x.test:443")).await.unwrap_err();
    assert_eq!(error.code(), "proxy_tls");
    assert_eq!(entries(&log).len(), 1);
}

#[tokio::test]
async fn socks5_tunnels_names_and_addresses() {
    for auth in [false, true] {
        let (address, log) = socks5_proxy(echo().await, auth).await;
        let secret = auth.then_some("good");
        let (engine, dns) = through(&proxy("p", "socks5", address, secret)).await;
        for destination in ["name.test:1", "192.0.2.9:2", "[2001:db8::9]:3"] {
            assert_echoes(&engine, destination).await;
        }
        assert_eq!(
            entries(&log),
            ["name:name.test:1", "ipv4:192.0.2.9:2", "ipv6:2001:db8::9:3"]
        );
        assert_no_dns(&dns);
    }
}

#[tokio::test]
async fn authentication_problems_are_distinguished() {
    let (http, _) = http_proxy(echo().await, Some(basic_auth()), None).await;
    let (socks, _) = socks5_proxy(echo().await, true).await;
    for (protocol, address) in [("http", http), ("socks5", socks)] {
        for (secret, expected) in [
            (None, "proxy_auth_required"),
            (Some("bad"), "proxy_auth_rejected"),
        ] {
            let (engine, _dns) = through(&proxy("p", protocol, address, secret)).await;
            let error = engine.connect(&target("x.test:1")).await.unwrap_err();
            assert_eq!(error.code(), expected, "{protocol}");
            assert!(!error.to_string().contains("wrong"));
        }
    }
}

#[tokio::test]
async fn missing_secrets_are_reported_when_configuring() {
    let entry = proxy("p", "http", closed().await, Some("absent"));
    let error = Engine::with_secrets(config(&entry), TestSecrets).unwrap_err();
    let EngineError::Config(error) = error else {
        panic!("{error}")
    };
    assert_eq!(error.issues[0].path, "proxies[0]");
}

#[tokio::test]
async fn bytes_sent_along_with_the_connect_response_are_kept() {
    let (address, _) = http_proxy(closed().await, None, None).await;
    let (engine, _dns) = through(&proxy("p", "http", address, None)).await;
    let mut connection = engine.connect(&target("greeting.test:25")).await.unwrap();
    let mut greeting = String::new();
    connection.read_to_string(&mut greeting).await.unwrap();
    assert_eq!(greeting, "welcome");
}

#[tokio::test]
async fn a_server_that_is_not_a_proxy_is_an_error() {
    for protocol in ["http", "socks5"] {
        // The echo server returns our own handshake, which is not a reply.
        let (engine, _dns) = through(&proxy("p", protocol, echo().await, None)).await;
        let result = engine.connect(&target("x.test:1")).await;
        assert_eq!(result.unwrap_err().code(), "proxy_protocol", "{protocol}");
    }
}

#[tokio::test]
async fn plain_http_is_forwarded_in_absolute_form() {
    let (origin, _) = origin(None).await;
    let (address, log) = http_proxy(origin, Some(basic_auth()), None).await;
    let (engine, dns) = through(&proxy("p", "http", address, Some("good"))).await;
    let report = engine.check("http://site.test/a?b=c").await.unwrap();
    assert_eq!((report.http_status, report.body_bytes), (200, 5));
    let head = &entries(&log)[0];
    assert!(
        head.starts_with("GET http://site.test:80/a?b=c HTTP/1.1\r\n"),
        "{head}"
    );
    assert_no_dns(&dns);
}

#[tokio::test]
async fn https_requests_work_through_each_kind_of_proxy() {
    let tls = TestTls::new(&["site.test"]);
    let (origin, log) = origin(Some(&tls)).await;
    let (http, _) = http_proxy(origin, None, None).await;
    let (socks, _) = socks5_proxy(origin, false).await;
    for (protocol, address) in [("http", http), ("socks5", socks)] {
        let entry = tls.trust() + &proxy("p", protocol, address, None);
        let (engine, _dns) = through(&entry).await;
        let report = engine.check("https://site.test/path").await.unwrap();
        assert_eq!(report.http_status, 200);
        assert_eq!(report.route.outbound.to_string(), "proxy:p");
        // The proxy must not be able to impersonate another site.
        let error = engine.check("https://other.test/").await.unwrap_err();
        assert!(matches!(error, CheckError::Engine(EngineError::Tls(_))));
    }
    assert_eq!(entries(&log).len(), 2);
}

#[tokio::test]
async fn failover_uses_only_the_listed_routes() {
    let echo = echo().await;
    let (good, _) = socks5_proxy(echo, false).await;
    let proxies =
        proxy("dead", "http", closed().await, None) + &proxy("good", "socks5", good, None);

    let engine = start(&format!(
        "routing.default = ['proxy:dead', 'proxy:good']\n{proxies}"
    ));
    let connection = engine.connect(&target("x.test:1")).await.unwrap();
    assert_eq!(connection.route.outbound.to_string(), "proxy:good");
    assert_eq!(
        connection.route.failed_attempts[0].code,
        "proxy_unreachable"
    );

    // The destination is directly reachable, but direct access is not listed.
    let engine = start(&format!("routing.default = ['proxy:dead']\n{proxies}"));
    let result = engine.connect(&target(&echo.to_string())).await;
    assert_eq!(result.unwrap_err().code(), "proxy_unreachable");
}

#[tokio::test]
async fn an_unreachable_destination_does_not_discredit_the_proxy() {
    let (http, _) = http_proxy(echo().await, None, None).await;
    let (socks, _) = socks5_proxy(echo().await, false).await;
    for (protocol, address) in [("http", http), ("socks5", socks)] {
        let (engine, _dns) = through(&proxy("p", protocol, address, None)).await;
        for _ in 0..3 {
            let error = engine.connect(&target("refused.test:1")).await.unwrap_err();
            assert_eq!(error.code(), "proxy_target_unreachable");
        }
        assert!(engine.diagnostics().outbounds[0].healthy);
    }
}
