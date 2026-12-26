//! Clients talk to the local proxy over raw sockets, so that the tests see the
//! exact bytes on both sides.
#![allow(clippy::unwrap_used)] // Test helpers may panic.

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
