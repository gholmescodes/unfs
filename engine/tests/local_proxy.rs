//! Clients talk to the local proxy over raw sockets, so that the tests see the
//! exact bytes on both sides.
#![allow(clippy::unwrap_used, clippy::expect_used)] // Test helpers may panic.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use unfs::{Engine, LocalProxy, LocalProxyAuth, Secret};

const LOOPBACK: &str = "127.0.0.1:0";
const LIMIT: Duration = Duration::from_secs(5);

async fn listen(engine: &Engine) -> LocalProxy {
    LocalProxy::bind(engine.clone(), LOOPBACK.parse().unwrap(), None)
        .await
        .unwrap()
}

async fn listen_with_password(engine: &Engine) -> LocalProxy {
    let auth = LocalProxyAuth::new(USER, &Secret::new(PASSWORD)).unwrap();
    LocalProxy::bind(engine.clone(), LOOPBACK.parse().unwrap(), Some(auth))
        .await
        .unwrap()
}

fn basic(password: &str) -> String {
    format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("{USER}:{password}"))
    )
}

/// Sends `request` and returns everything received until the proxy closes.
async fn exchange(proxy: &LocalProxy, request: impl AsRef<[u8]>) -> String {
    let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
    stream.write_all(request.as_ref()).await.unwrap();
    let mut response = Vec::new();
    timeout(LIMIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

async fn get(proxy: &LocalProxy, url: &str) -> String {
    let request = format!("GET {url} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    exchange(proxy, request).await
}

async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(timeout(LIMIT, stream.read_u8()).await.unwrap().unwrap());
    }
    String::from_utf8(head).unwrap()
}

async fn http_tunnel(proxy: &LocalProxy, target: &str) -> TcpStream {
    let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    stream
}

/// Performs a SOCKS5 handshake and returns the stream with the reply code.
async fn socks5(proxy: &LocalProxy, command: u8, host: &str, port: u16) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, command, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    timeout(LIMIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    (stream, reply[1])
}

async fn assert_echoes(stream: &mut TcpStream) {
    stream.write_all(b"ping").await.unwrap();
    let mut answer = [0; 4];
    timeout(LIMIT, stream.read_exact(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&answer, b"ping");
}

async fn assert_closed(stream: &mut TcpStream) {
    let read = timeout(LIMIT, stream.read(&mut [0; 16])).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

#[tokio::test]
async fn tunnels_http_connect_and_socks5_on_one_port() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let server = echo().await;

    let mut stream = http_tunnel(&proxy, &server.to_string()).await;
    assert_echoes(&mut stream).await;
    // Closing one direction must let the other one finish.
    stream.write_all(b"last").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut rest = String::new();
    timeout(LIMIT, stream.read_to_string(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rest, "last");

    let (mut stream, code) = socks5(&proxy, 1, "127.0.0.1", server.port()).await;
    assert_eq!(code, 0);
    assert_echoes(&mut stream).await;
    assert_eq!(engine.status().active_connections, 1);
}

#[tokio::test]
async fn forwards_plain_http_without_connection_headers() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let (server, log) = origin(None).await;
    let response = exchange(
        &proxy,
        format!(
            "GET http://{server}/a?b=c HTTP/1.1\r\nHost: other.example\r\n\
             Proxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\n\
             X-Private: 1\r\nX-Kept: 2\r\nConnection: close, X-Private\r\n\r\n"
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("hello"), "{response}");

    let seen = entries(&log).remove(0);
    assert!(seen.starts_with("GET /a?b=c HTTP/1.1\r\n"), "{seen}");
    let lower = seen.to_lowercase();
    assert!(lower.contains(&format!("host: {server}\r\n")), "{seen}");
    assert!(lower.contains("x-kept: 2"), "{seen}");
    for absent in ["other.example", "proxy-", "x-private", "via", "forwarded"] {
        assert!(!lower.contains(absent), "{absent} in {seen}");
    }
}

#[tokio::test]
async fn one_client_connection_can_make_several_requests() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let (server, log) = origin(None).await;
    let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
    for i in 0..3 {
        let request = format!("GET http://{server}/{i} HTTP/1.1\r\nHost: x\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let head = read_head(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut body = [0; 5];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"hello");
    }
    assert_eq!(entries(&log).len(), 3);
}

#[tokio::test]
async fn streams_request_bodies_and_never_forwards_ambiguous_lengths() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let server = TcpListener::bind(LOOPBACK).await.unwrap();
    let address = server.local_addr().unwrap();
    let received = tokio::spawn(async move {
        let (mut stream, _) = server.accept().await.unwrap();
        let mut seen = Vec::new();
        while !seen.ends_with(b"0\r\n\r\n") {
            seen.push(stream.read_u8().await.unwrap());
        }
        stream
            .write_all(
                b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        String::from_utf8(seen).unwrap().to_lowercase()
    });
    let response = exchange(
        &proxy,
        format!(
            "POST http://{address}/ HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        ),
    )
    .await;
    // Refusing the ambiguous request outright would be just as safe.
    if response.starts_with("HTTP/1.1 400") {
        received.abort();
        return;
    }
    assert!(response.starts_with("HTTP/1.1 201"), "{response}");
    let seen = received.await.unwrap();
    assert!(seen.contains("transfer-encoding: chunked"), "{seen}");
    assert!(!seen.contains("content-length"), "{seen}");
    assert!(seen.contains("5\r\nhello\r\n"), "{seen}");
}

#[tokio::test]
async fn a_password_is_enforced_for_both_protocols() {
    let engine = start("");
    let proxy = listen_with_password(&engine).await;
    let server = echo().await;

    for (authorization, status) in [
        (None, "407"),
        (Some(basic("wrong")), "407"),
        (Some(basic(PASSWORD)), "200"),
    ] {
        let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
        let header = authorization.map_or(String::new(), |value| {
            format!("Proxy-Authorization: {value}\r\n")
        });
        let request = format!("CONNECT {server} HTTP/1.1\r\nHost: x\r\n{header}\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let head = read_head(&mut stream).await;
        assert!(head.starts_with(&format!("HTTP/1.1 {status}")), "{head}");
        let challenged = head.to_lowercase().contains("proxy-authenticate: basic");
        assert_eq!(challenged, status == "407");
    }

    let mut unauthenticated = TcpStream::connect(proxy.address()).await.unwrap();
    unauthenticated.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    unauthenticated.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0xff]);

    for (password, status) in [("wrong", 1), (PASSWORD, 0)] {
        let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
        stream.write_all(&[5, 2, 0, 2]).await.unwrap();
        stream.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 2]);
        let mut message = vec![1, USER.len() as u8];
        message.extend_from_slice(USER.as_bytes());
        message.push(password.len() as u8);
        message.extend_from_slice(password.as_bytes());
        stream.write_all(&message).await.unwrap();
        let mut answer = [0; 2];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, [1, status]);
        if status != 0 {
            assert_closed(&mut stream).await;
        }
    }
    // Only the one request with the right password went anywhere.
    assert_eq!(engine.diagnostics().connections.opened, 1);
}

#[tokio::test]
async fn names_are_left_to_the_upstream_proxy() {
    let server = echo().await;
    let (upstream, log) = socks5_proxy(server, false).await;
    let engine = start(&format!(
        "routing.default = ['proxy:up']\n{}",
        proxy("up", "socks5", upstream, None)
    ));
    let local = listen(&engine).await;
    let mut stream = http_tunnel(&local, "only-there.test:443").await;
    assert_echoes(&mut stream).await;
    let (mut stream, code) = socks5(&local, 1, "only-there.test", 443).await;
    assert_eq!(code, 0);
    assert_echoes(&mut stream).await;
    assert_eq!(entries(&log), ["name:only-there.test:443"; 2]);
}

#[tokio::test]
async fn client_and_upstream_passwords_are_kept_apart() {
    let (server, origin_log) = origin(None).await;
    let (upstream, log) = http_proxy(server, Some(basic(PASSWORD)), None).await;
    let engine = start(&format!(
        "routing.default = ['proxy:up']\n{}",
        proxy("up", "http", upstream, Some("good"))
    ));
    let local = listen(&engine).await;
    let response = exchange(
        &local,
        "GET http://site.test/x HTTP/1.1\r\nHost: site.test\r\n\
         Proxy-Authorization: Basic Y2xpZW50\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let seen = entries(&log).remove(0);
    assert!(
        seen.starts_with("GET http://site.test/x HTTP/1.1"),
        "{seen}"
    );
    assert!(seen.contains(&basic(PASSWORD)), "{seen}");
    assert!(!seen.contains("Y2xpZW50"), "{seen}");
    assert_eq!(entries(&origin_log).len(), 1);
}

#[tokio::test]
async fn failures_are_reported_to_the_client() {
    let engine = start("[[routing.rules]]\nname='ads'\ndomains=['ads.test']\noutbounds=['block']");
    let proxy = listen(&engine).await;
    let refused = closed().await;

    let blocked = get(&proxy, "http://ads.test/").await;
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    assert!(blocked.contains("blocked_by_rule"), "{blocked}");
    let failed = get(&proxy, &format!("http://{refused}/")).await;
    assert!(failed.starts_with("HTTP/1.1 502"), "{failed}");
    assert!(failed.contains("connection_refused"), "{failed}");
    for (url, reason) in [
        ("/", "not_a_proxy_request"),
        ("https://site.test/", "not_a_proxy_request"),
        ("http://site.test:0/", "invalid_target"),
    ] {
        let response = get(&proxy, url).await;
        assert!(response.starts_with("HTTP/1.1 400"), "{url}: {response}");
        assert!(response.contains(reason), "{url}: {response}");
    }

    assert_eq!(socks5(&proxy, 1, "ads.test", 80).await.1, 2);
    assert_eq!(socks5(&proxy, 1, "127.0.0.1", refused.port()).await.1, 5);
    assert_eq!(socks5(&proxy, 1, "bad host", 80).await.1, 1);
    // UDP ASSOCIATE.
    assert_eq!(socks5(&proxy, 3, "site.test", 80).await.1, 7);
}

#[tokio::test]
async fn nothing_gets_out_while_a_required_tunnel_is_down() {
    let engine = start("[tunnel]\ninterface = 'unfs-missing0'");
    let proxy = listen(&engine).await;
    let server = TcpListener::bind(LOOPBACK).await.unwrap();
    let address = server.local_addr().unwrap();
    let response = get(&proxy, &format!("http://{address}/")).await;
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    assert!(response.contains("egress_blocked"), "{response}");
    assert_eq!(socks5(&proxy, 1, "127.0.0.1", address.port()).await.1, 2);
    let contacted = timeout(Duration::from_millis(100), server.accept()).await;
    assert!(contacted.is_err(), "traffic leaked");
}

#[tokio::test]
async fn policy_changes_and_shutdown_close_client_connections() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let server = echo().await.to_string();

    let mut stream = http_tunnel(&proxy, &server).await;
    engine
        .apply_config(config("routing.default = ['block']"))
        .unwrap();
    assert_closed(&mut stream).await;
    engine.apply_config(config("")).unwrap();

    let mut tunnel = http_tunnel(&proxy, &server).await;
    let mut idle = TcpStream::connect(proxy.address()).await.unwrap();
    let address = proxy.address();
    timeout(LIMIT, proxy.shutdown()).await.unwrap();
    assert_closed(&mut tunnel).await;
    assert_closed(&mut idle).await;
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn only_listens_on_loopback() {
    let address: SocketAddr = "0.0.0.0:0".parse().unwrap();
    assert!(LocalProxy::bind(start(""), address, None).await.is_err());
}

#[test]
fn credentials_that_cannot_be_transmitted_are_refused() {
    for (user, password) in [("", "x"), ("a:b", "x"), ("a", ""), ("a", &*"x".repeat(256))] {
        assert!(LocalProxyAuth::new(user, &Secret::new(password)).is_err());
    }
}

/// Sends raw bytes, leaves the connection open, and returns everything received
/// until the proxy closes it. A connection reset is an error: it can destroy a
/// reply before the client has read it.
async fn send_raw(proxy: &LocalProxy, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    let mut answer = Vec::new();
    timeout(LIMIT, stream.read_to_end(&mut answer))
        .await
        .expect("the proxy must close the connection")
        .expect("the proxy must not reset the connection");
    answer
}

fn refusal(code: u8) -> Vec<u8> {
    [&[5, 0][..], &[5, code, 0, 1, 0, 0, 0, 0, 0, 0]].concat()
}

#[tokio::test]
async fn malformed_socks5_messages_get_an_error_reply() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let ipv4 = [1, 127, 0, 0, 1, 0, 80];
    for (case, request, code) in [
        ("version 4", [&[4, 1, 0][..], &ipv4].concat(), 1),
        ("version 0", [&[0, 1, 0][..], &ipv4].concat(), 1),
        ("reserved 1", [&[5, 1, 1][..], &ipv4].concat(), 1),
        ("reserved 255", [&[5, 1, 255][..], &ipv4].concat(), 1),
        ("BIND", [&[5, 2, 0][..], &ipv4].concat(), 7),
        ("UDP ASSOCIATE", [&[5, 3, 0][..], &ipv4].concat(), 7),
        ("command 0", [&[5, 0, 0][..], &ipv4].concat(), 7),
        ("port 0", vec![5, 1, 0, 1, 127, 0, 0, 1, 0, 0], 1),
        ("empty name", vec![5, 1, 0, 3, 0, 0, 80], 1),
        ("name not UTF-8", vec![5, 1, 0, 3, 2, 0xff, 0xfe, 0, 80], 1),
        (
            "address type 0",
            vec![5, 1, 0, 0, 127, 0, 0, 1, 0, 80, 1, 2, 3],
            8,
        ),
        (
            "address type 2",
            vec![5, 1, 0, 2, 127, 0, 0, 1, 0, 80, 1, 2, 3],
            8,
        ),
    ] {
        let message = [&[5, 1, 0][..], &request].concat();
        assert_eq!(send_raw(&proxy, &message).await, refusal(code), "{case}");
    }
    assert_eq!(engine.diagnostics().connections.opened, 0);
}

#[tokio::test]
async fn invalid_socks5_greetings_are_refused() {
    let engine = start("");
    let proxy = listen(&engine).await;
    for version in [0, 1, 4, 6, 255] {
        let request = [version, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80];
        let answer = send_raw(&proxy, &request).await;
        assert_ne!(answer.first(), Some(&5), "version {version}: {answer:?}");
    }
    // No methods at all, and only ones the proxy does not offer.
    assert_eq!(send_raw(&proxy, &[5, 0]).await, [5, 0xff]);
    assert_eq!(send_raw(&proxy, &[5, 2, 1, 2, 9, 9]).await, [5, 0xff]);
    assert_eq!(engine.diagnostics().connections.opened, 0);
}

#[tokio::test]
async fn malformed_socks5_passwords_are_refused() {
    let engine = start("");
    let proxy = listen_with_password(&engine).await;
    let field = |value: &str| [&[value.len() as u8], value.as_bytes()].concat();
    let connect = [5, 1, 0, 1, 127, 0, 0, 1, 0, 80];
    for (case, version, user, password) in [
        ("wrong password", 1, USER, "wrong"),
        ("wrong user", 1, "mallory", PASSWORD),
        ("empty", 1, "", ""),
        ("wrong version", 5, USER, PASSWORD),
    ] {
        // The request is sent early, in the hope that the proxy acts on it.
        let message = [
            &[5, 1, 2, version][..],
            &field(user),
            &field(password),
            &connect,
        ]
        .concat();
        assert_eq!(send_raw(&proxy, &message).await, [5, 2, 1, 1], "{case}");
    }
    assert_eq!(engine.diagnostics().connections.opened, 0);
}

#[tokio::test]
async fn truncated_socks5_handshakes_are_harmless() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let server = echo().await;
    let mut message = vec![5, 1, 0, 5, 1, 0, 3, 9];
    message.extend_from_slice(b"127.0.0.1");
    message.extend_from_slice(&server.port().to_be_bytes());
    for length in 0..message.len() {
        let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
        stream.write_all(&message[..length]).await.unwrap();
        stream.shutdown().await.unwrap();
        assert_closed_eventually(&mut stream).await;
    }
    assert_eq!(engine.diagnostics().connections.opened, 0);
    let (mut stream, code) = socks5(&proxy, 1, "127.0.0.1", server.port()).await;
    assert_eq!(code, 0);
    assert_echoes(&mut stream).await;
}

async fn assert_closed_eventually(stream: &mut TcpStream) {
    let mut rest = Vec::new();
    let _ = timeout(LIMIT, stream.read_to_end(&mut rest)).await.unwrap();
}

#[tokio::test]
async fn socks5_addresses_and_ports_are_read_correctly() {
    let (upstream, log) = socks5_proxy(echo().await, false).await;
    let engine = start(&format!(
        "routing.default = ['proxy:up']\n{}",
        proxy("up", "socks5", upstream, None)
    ));
    let local = listen(&engine).await;
    let ipv6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for address in [
        &[1, 192, 0, 2, 7][..],
        &[&[4][..], &ipv6].concat(),
        b"\x03\x09site.test",
    ] {
        let mut stream = TcpStream::connect(local.address()).await.unwrap();
        let message = [&[5, 1, 0, 5, 1, 0][..], address, &[0x12, 0x34]].concat();
        stream.write_all(&message).await.unwrap();
        let mut answer = [0; 12];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer[..4], [5, 0, 5, 0]);
        assert_echoes(&mut stream).await;
    }
    assert_eq!(
        entries(&log),
        [
            "ipv4:192.0.2.7:4660",
            "ipv6:2001:db8::1:4660",
            "name:site.test:4660"
        ]
    );
}

#[tokio::test]
async fn malformed_http_requests_never_open_a_connection() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let (server, log) = origin(None).await;
    let oversized = format!(
        "GET http://{server}/ HTTP/1.1\r\nX: {}\r\n\r\n",
        "x".repeat(1 << 20)
    );
    for (request, status) in [
        (format!("CONNECT {} HTTP/1.1\r\n\r\n", server.ip()), "400"),
        (format!("CONNECT {}:0 HTTP/1.1\r\n\r\n", server.ip()), "400"),
        (
            format!("CONNECT {}:99999 HTTP/1.1\r\n\r\n", server.ip()),
            "400",
        ),
        (format!("CONNECT user@{server} HTTP/1.1\r\n\r\n"), "400"),
        (format!("CONNECT http://{server}/ HTTP/1.1\r\n\r\n"), "400"),
        (
            format!("GET http://user:pw@{server}/ HTTP/1.1\r\n\r\n"),
            "400",
        ),
        (format!("GET ftp://{server}/ HTTP/1.1\r\n\r\n"), "400"),
        (format!("GET {server} HTTP/1.1\r\n\r\n"), "400"),
        ("OPTIONS * HTTP/1.1\r\n\r\n".into(), "400"),
        (format!("GET http://{server}/ HTTP/9.9\r\n\r\n"), "400"),
        (format!("GET http://{server}/ a HTTP/1.1\r\n\r\n"), "400"),
        (
            format!("GET http://{server}/ HTTP/1.1\r\nbad header\r\n\r\n"),
            "400",
        ),
        (
            format!("POST http://{server}/ HTTP/1.1\r\nContent-Length: x\r\n\r\n"),
            "400",
        ),
        (
            format!(
                "POST http://{server}/ HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
            ),
            "501",
        ),
        ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".into(), "4"),
        (oversized, "431"),
    ] {
        let line: String = request.chars().take(60).collect();
        // Ask for the connection to close, so that the answer has an end.
        let request = request.replacen("\r\n", "\r\nConnection: close\r\n", 1);
        let mut stream = TcpStream::connect(proxy.address()).await.unwrap();
        // Writing an oversized request fails once the proxy gives up on it.
        let _ = stream.write_all(request.as_bytes()).await;
        let mut answer = Vec::new();
        let read = timeout(LIMIT, stream.read_to_end(&mut answer)).await;
        assert!(read.is_ok(), "{line}: still open");
        let answer = String::from_utf8_lossy(&answer);
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")) || status == "431",
            "{line}: {answer}"
        );
        assert!(!answer.contains(" 200 "), "{line}: {answer}");
    }
    assert_eq!(engine.diagnostics().connections.opened, 0);
    assert!(entries(&log).is_empty());
}

/// A server that accepts connections and never answers. Returns the accepted
/// connections.
async fn silent() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<TcpStream>) {
    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = sender.send(stream);
        }
    });
    (address, receiver)
}

#[tokio::test]
async fn timeouts_are_reported_as_such() {
    let (upstream, _accepted) = silent().await;
    let engine = start(&format!(
        "routing.default = ['proxy:up']\ntimeouts.handshake_ms = 100\n{}",
        proxy("up", "http", upstream, None)
    ));
    let local = listen(&engine).await;
    let answer = exchange(
        &local,
        "CONNECT site.test:443 HTTP/1.1\r\nConnection: close\r\n\r\n",
    );
    let answer = answer.await;
    assert!(answer.starts_with("HTTP/1.1 504"), "{answer}");
}

#[tokio::test]
async fn a_client_that_leaves_early_releases_the_upstream() {
    let (upstream, mut accepted) = silent().await;
    let engine = start(&format!(
        "[[routing.rules]]\nname='stuck'\ndomains=['stuck.test']\noutbounds=['proxy:up']\n{}",
        proxy("up", "http", upstream, None)
    ));
    let local = listen(&engine).await;
    // Leaves while the engine is still connecting, or waiting for an answer.
    let mut named = vec![5, 1, 0, 5, 1, 0, 3, 10];
    named.extend_from_slice(b"stuck.test\x01\xbb");
    for (case, message) in [
        ("SOCKS5", named),
        (
            "CONNECT",
            b"CONNECT stuck.test:443 HTTP/1.1\r\n\r\n".to_vec(),
        ),
        (
            "GET",
            format!("GET http://{upstream}/ HTTP/1.1\r\n\r\n").into_bytes(),
        ),
    ] {
        let mut client = TcpStream::connect(local.address()).await.unwrap();
        client.write_all(&message).await.unwrap();
        let mut server = timeout(LIMIT, accepted.recv()).await.unwrap().unwrap();
        assert!(server.read(&mut [0; 1024]).await.unwrap() > 0);
        drop(client);
        let left = timeout(Duration::from_secs(2), server.read(&mut [0; 1024])).await;
        assert!(matches!(left, Ok(Ok(0) | Err(_))), "{case}: {left:?}");
    }
}

#[tokio::test]
async fn stopping_the_engine_closes_tunnels_and_refuses_new_ones() {
    let engine = start("");
    let proxy = listen(&engine).await;
    let server = echo().await;
    let mut http = http_tunnel(&proxy, &server.to_string()).await;
    let (mut socks, _) = socks5(&proxy, 1, "127.0.0.1", server.port()).await;
    assert_echoes(&mut http).await;
    assert_echoes(&mut socks).await;

    timeout(LIMIT, engine.shutdown()).await.unwrap();
    assert_closed(&mut http).await;
    assert_closed(&mut socks).await;
    let answer = get(&proxy, &format!("http://{server}/")).await;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert_eq!(socks5(&proxy, 1, "127.0.0.1", server.port()).await.1, 1);
    timeout(LIMIT, proxy.shutdown()).await.unwrap();
}
