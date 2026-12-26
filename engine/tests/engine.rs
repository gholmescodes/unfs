#![allow(clippy::unwrap_used)] // Test helpers may panic.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use unfs::{CheckError, Engine, EngineConfig, EngineError, EngineState, Target};

fn at(address: SocketAddr) -> Target {
    address.to_string().parse().unwrap()
}

const MISSING_TUNNEL: &str = "[tunnel]\ninterface = 'unfs-missing0'\npoll_interval_ms = 100\n";

#[tokio::test]
async fn lifecycle() {
    let server = echo().await;
    let engine = Engine::new(EngineConfig::default()).unwrap();
    assert_eq!(engine.status().state, EngineState::Created);
    let early = engine.connect(&at(server)).await;
    assert!(matches!(early, Err(EngineError::NotRunning)));

    engine.start().unwrap();
    assert!(matches!(engine.start(), Err(EngineError::AlreadyStarted)));
    let mut connection = engine.connect(&at(server)).await.unwrap();
    assert_eq!(engine.status().active_connections, 1);

    // Shutting down closes connections that are still in use.
    let reading = tokio::spawn(async move { connection.read_u8().await });
    tokio::task::yield_now().await;
    timeout(Duration::from_secs(5), engine.shutdown())
        .await
        .unwrap();
    assert!(reading.await.unwrap().is_err());
    assert_eq!(engine.status().state, EngineState::Stopped);
    assert_eq!(engine.status().active_connections, 0);
    let late = engine.connect(&at(server)).await;
    assert!(matches!(late, Err(EngineError::NotRunning)));
    assert!(engine.start().is_err());
    assert!(engine.apply_config(EngineConfig::default()).is_err());
    engine.shutdown().await;
}

#[tokio::test]
async fn dropping_the_engine_closes_its_connections() {
    let engine = start(
        MISSING_TUNNEL
            .replace("[tunnel]", "[tunnel]\nrequired = false")
            .as_str(),
    );
    let mut connection = engine.connect(&at(echo().await)).await.unwrap();
    drop(engine);
    assert!(connection.write_all(b"x").await.is_err());
}

#[tokio::test]
async fn configuration_changes_close_connections_only_when_policy_changes() {
    let engine = start("");
    let mut connection = engine.connect(&at(echo().await)).await.unwrap();

    let same = engine.apply_config(engine.config()).unwrap();
    assert!(!same.changed && same.generation == 1);

    let timeouts = engine.apply_config(config("timeouts.dns_ms = 99")).unwrap();
    assert!(timeouts.changed && !timeouts.connections_closed);
    connection.write_all(b"x").await.unwrap();
    assert_eq!(connection.read_u8().await.unwrap(), b'x');

    let invalid = engine.apply_config(config("timeouts.dns_ms = 0"));
    assert!(matches!(invalid, Err(EngineError::Config(_))));
    assert_eq!(engine.config().timeouts.dns_ms, 99);

    let blocked = config("routing.default = ['block']");
    assert!(engine.apply_config(blocked).unwrap().connections_closed);
    assert!(connection.write_all(b"x").await.is_err());
    let error = engine.connect(&at(echo().await)).await.unwrap_err();
    assert_eq!(error.code(), "blocked_by_rule");
}

#[tokio::test]
async fn a_policy_change_abandons_connections_still_being_made() {
    // Accepts connections but never answers the proxy handshake.
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let entry = proxy("p", "http", stalled.local_addr().unwrap(), None);
    let engine = start(&format!("routing.default = ['proxy:p']\n{entry}"));
    let connecting = tokio::spawn({
        let engine = engine.clone();
        async move { engine.connect(&"x.test:1".parse().unwrap()).await }
    });
    let _accepted = stalled.accept().await.unwrap();
    engine.apply_config(EngineConfig::default()).unwrap();
    let result = timeout(Duration::from_secs(5), connecting).await.unwrap();
    assert!(matches!(result.unwrap(), Err(EngineError::Superseded)));
}

#[tokio::test]
async fn a_required_tunnel_that_is_down_blocks_everything() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_port = dns.local_addr().unwrap().port();
    let server_address = server.local_addr().unwrap();
    let engine = start(
        &(MISSING_TUNNEL.to_owned()
            + &resolver("watched", "udp", dns_port, "")
            + &proxy("p", "http", server_address, None)
            + "[[routing.rules]]\nname='proxied'\nports=[1]\noutbounds=['proxy:p']\n"),
    );
    assert!(engine.status().egress_blocked);

    let by_proxy: Target = "x.test:1".parse().unwrap();
    for target in [at(server_address), by_proxy] {
        let tcp = engine.connect(&target).await.unwrap_err();
        assert_eq!(tcp.code(), "egress_blocked");
        let quic = engine.connect_quic(&target, &[b"h3"]).await.unwrap_err();
        assert_eq!(quic.code(), "egress_blocked");
    }
    let name = unfs::Host::parse("host.test").unwrap();
    let lookup = engine.resolve(&name).await.unwrap_err();
    assert_eq!(lookup.code(), "egress_blocked");

    let quiet = Duration::from_millis(100);
    assert!(timeout(quiet, server.accept()).await.is_err());
    assert!(dns.try_recv(&mut [0; 512]).is_err());
}

#[tokio::test]
async fn an_optional_tunnel_that_is_down_only_blocks_its_own_routes() {
    let server = echo().await;
    let tunnel = MISSING_TUNNEL.to_owned() + "required = false\n";
    let engine = start(&tunnel);
    engine.connect(&at(server)).await.unwrap();

    let engine = start(&format!("routing.default = ['tunnel']\n{tunnel}"));
    let error = engine.connect(&at(server)).await.unwrap_err();
    assert_eq!(error.code(), "egress_blocked");
}

/// Uses the loopback interface as a stand-in for a tunnel, which exercises real
/// interface binding for TCP, DNS and QUIC.
#[cfg(target_vendor = "apple")]
#[tokio::test]
async fn traffic_flows_through_a_tunnel_that_is_up() {
    let tls = TestTls::new(&["host.test"]);
    let mut dns = DnsServer::new();
    let engine = start(
        &(tls.trust()
            + "[tunnel]\ninterface = 'lo0'\nexpected_network = '127.0.0.0/8'\n"
            + &resolver("r", "udp", dns.udp().await, "")),
    );
    assert!(!engine.status().egress_blocked);
    let port = echo().await.port();
    let target = Target::new("host.test", port).unwrap();
    let mut connection = engine.connect(&target).await.unwrap();
    connection.write_all(b"x").await.unwrap();
    assert_eq!(connection.read_u8().await.unwrap(), b'x');

    let port = quic_echo(&tls).port();
    let target = Target::new("host.test", port).unwrap();
    engine.connect_quic(&target, &[b"echo"]).await.unwrap();
}

fn quic_echo(tls: &TestTls) -> SocketAddr {
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls.server_config(b"echo")).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                    let data = receive.read_to_end(1024).await.unwrap();
                    send.write_all(&data).await.unwrap();
                    send.finish().unwrap();
                }
            });
        }
    });
    address
}

#[tokio::test]
async fn quic_carries_data_verifies_certificates_and_obeys_shutdown() {
    let tls = TestTls::new(&["127.0.0.1"]);
    let server = at(quic_echo(&tls));
    let engine = start(&tls.trust());
    let (connection, route) = engine.connect_quic(&server, &[b"echo"]).await.unwrap();
    assert_eq!(route.outbound.to_string(), "direct");
    let (mut send, mut receive) = connection.open_bi().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    send.finish().unwrap();
    assert_eq!(receive.read_to_end(16).await.unwrap(), b"ping");
    assert_eq!(engine.status().active_connections, 1);
    engine.shutdown().await;
    assert!(connection.close_reason().is_some());

    let untrusting = start("");
    let error = untrusting.connect_quic(&server, &[b"echo"]).await;
    assert_eq!(error.unwrap_err().code(), "quic_failed");
}

#[tokio::test]
async fn quic_never_bypasses_a_proxy() {
    let entry = proxy("p", "socks5", closed().await, None);
    let engine = start(&format!("routing.default = ['proxy:p']\n{entry}"));
    let target: Target = "x.test:443".parse().unwrap();
    let error = engine.connect_quic(&target, &[b"h3"]).await.unwrap_err();
    assert_eq!(error.code(), "no_udp_route");
}

#[tokio::test]
async fn checks_measure_a_direct_https_request() {
    let tls = TestTls::new(&["host.test"]);
    let (origin, log) = origin(Some(&tls)).await;
    let mut dns = DnsServer::new();
    let engine = start(&(tls.trust() + &resolver("r", "udp", dns.udp().await, "")));
    let url = format!("https://host.test:{}/x?y=1", origin.port());
    let report = engine.check(&url).await.unwrap();
    assert_eq!((report.http_status, report.body_bytes), (200, 5));
    assert_eq!(report.route.dns.unwrap().resolver.as_deref(), Some("r"));
    assert!(report.timings.total_ms >= report.timings.connect_ms);
    let head = &entries(&log)[0];
    assert!(head.starts_with("GET /x?y=1 HTTP/1.1\r\n"));
    assert!(
        head.contains(&format!("host: host.test:{}\r\n", origin.port())),
        "{head}"
    );

    let events = engine.diagnostics().events;
    assert_eq!(
        (events.connect_latency.count, events.dns_latency.count),
        (1, 1)
    );

    for url in ["ftp://x/", "http://user:pw@x/", "nonsense"] {
        let error = engine.check(url).await.unwrap_err();
        assert!(matches!(error, CheckError::InvalidUrl), "{url}");
    }
}

#[tokio::test]
async fn untrusted_https_servers_are_rejected() {
    let tls = TestTls::new(&["127.0.0.1"]);
    let (origin, log) = origin(Some(&tls)).await;
    let engine = start("");
    let error = engine
        .check(&format!("https://{origin}/"))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "tls_failed");
    assert!(entries(&log).is_empty(), "no request may be sent");
    assert_eq!(
        engine.diagnostics().events.recent_errors[0].code,
        "tls_failed"
    );
}

#[tokio::test]
async fn stalled_servers_time_out() {
    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = stalled.local_addr().unwrap();
    let engine = start("timeouts.check_ms = 100");
    let error = engine
        .check(&format!("http://{address}/"))
        .await
        .unwrap_err();
    assert!(matches!(error, CheckError::Timeout));

    let entry = proxy("p", "socks5", address, None);
    let engine = start(&format!(
        "timeouts.handshake_ms = 100\nrouting.default = ['proxy:p']\n{entry}"
    ));
    let error = engine.connect(&"x.test:1".parse().unwrap()).await;
    assert_eq!(error.unwrap_err().code(), "proxy_timeout");
}
