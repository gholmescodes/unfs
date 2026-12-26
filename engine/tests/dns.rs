#![allow(clippy::unwrap_used)] // Test helpers may panic.

mod common;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use common::*;
use tokio::net::UdpSocket;
use unfs::dns::Source;
use unfs::{Engine, EngineError, Host};

const LOCALHOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

fn host(name: &str) -> Host {
    Host::parse(name).unwrap()
}

async fn assert_resolves_then_caches(engine: &Engine, resolver: &str) {
    let first = engine.resolve(&host("host.test")).await.unwrap();
    assert_eq!(first.addresses, [LOCALHOST]);
    assert_eq!(first.source, Source::Resolver);
    assert_eq!(first.resolver.as_deref(), Some(resolver));
    let second = engine.resolve(&host("HOST.test.")).await.unwrap();
    assert_eq!(second.source, Source::Cache);
    assert_eq!(second.addresses, [LOCALHOST]);
}

#[tokio::test]
async fn resolves_over_every_protocol() {
    let tls = TestTls::new(&["dns.test"]);
    let mut server = DnsServer::new();
    let doh = "server_name='dns.test'\npath='/custom'";
    for (protocol, port, extra) in [
        ("udp", server.udp().await, ""),
        ("tcp", server.tcp().await, ""),
        ("tls", server.tls(&tls).await, "server_name='dns.test'"),
        ("https", server.https(&tls, "/custom").await, doh),
    ] {
        let engine = start(&(tls.trust() + &resolver("r", protocol, port, extra)));
        assert_resolves_then_caches(&engine, "r").await;
    }
}

#[tokio::test]
async fn encrypted_resolvers_must_present_a_valid_certificate() {
    let tls = TestTls::new(&["dns.test"]);
    let mut server = DnsServer::new();
    let dot = server.tls(&tls).await;
    let doh = server.https(&tls, "/dns-query").await;
    for (protocol, port) in [("tls", dot), ("https", doh)] {
        let right = resolver("r", protocol, port, "server_name='dns.test'");
        let wrong = resolver("r", protocol, port, "server_name='other.test'");
        // An unknown authority, then a trusted one but for the wrong name.
        for config in [right, tls.trust() + &wrong] {
            let error = start(&config).resolve(&host("host.test")).await;
            assert_eq!(error.unwrap_err().code(), "dns_failed", "{protocol}");
        }
    }
}

#[tokio::test]
async fn missing_names_are_final_and_cached() {
    let mut server = DnsServer::new();
    let port = server.udp().await;
    // A second resolver must not be asked after a definite "no".
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let engine = start(&(resolver("a", "udp", port, "") + &resolver("b", "udp", silent_port, "")));
    for _ in 0..2 {
        let error = engine.resolve(&host("nope.test")).await.unwrap_err();
        assert_eq!(error.code(), "dns_not_found");
    }
    assert_eq!(engine.diagnostics().resolvers[0].successes, 1, "one query");
    assert!(silent.try_recv(&mut [0; 512]).is_err());
}

#[tokio::test]
async fn fails_over_and_then_avoids_the_broken_resolver() {
    let mut server = DnsServer::new();
    let good = server.udp().await;
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let engine = start(
        &("timeouts.dns_ms = 200\ndns.cache_size = 0\n".to_owned()
            + &resolver("broken", "udp", silent_port, "")
            + &resolver("good", "udp", good, "")),
    );
    for _ in 0..2 {
        let found = engine.resolve(&host("host.test")).await.unwrap();
        assert_eq!(found.resolver.as_deref(), Some("good"));
    }
    let health = engine.diagnostics().resolvers;
    assert!(!health[0].healthy && health[1].healthy);
    assert_eq!(health[0].last_error, Some("timed out"));

    let started = Instant::now();
    engine.resolve(&host("host.test")).await.unwrap();
    assert!(started.elapsed() < Duration::from_millis(150), "no waiting");
}

#[tokio::test]
async fn total_failure_names_each_resolver_but_not_the_query() {
    let port = closed().await.port();
    let engine = start(&resolver("only", "tcp", port, ""));
    let error = engine.resolve(&host("private.test")).await.unwrap_err();
    assert!(matches!(error, EngineError::Dns(_)));
    let message = error.to_string();
    assert!(message.contains("only: ") && !message.contains("private"));
    let report = serde_json::to_string(&engine.diagnostics()).unwrap();
    assert!(report.contains("dns_failed") && !report.contains("private"));
}

#[tokio::test]
async fn addresses_and_localhost_need_no_resolver() {
    let engine = start(&resolver("dead", "udp", closed().await.port(), ""));
    let literal = engine.resolve(&host("192.0.2.7")).await.unwrap();
    assert_eq!(literal.source, Source::Literal);
    let local = engine.resolve(&host("app.localhost")).await.unwrap();
    assert!(local.addresses.iter().all(IpAddr::is_loopback));
}
