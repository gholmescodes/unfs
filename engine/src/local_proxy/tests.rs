//! Limits and timeouts, with values short enough to test.

use std::net::IpAddr;

use tokio::sync::mpsc;

use super::*;
use crate::EngineConfig;

const SOON: Duration = Duration::from_millis(200);
const NEVER: Duration = Duration::from_secs(3600);
const PATIENCE: Duration = Duration::from_secs(5);

async fn proxy(limits: Limits) -> LocalProxy {
    let engine = Engine::new(EngineConfig::default()).unwrap();
    engine.start().unwrap();
    LocalProxy::bind_with(engine, "127.0.0.1:0".parse().unwrap(), None, limits)
        .await
        .unwrap()
}

/// A server that hands its connections to the test.
async fn server() -> (SocketAddr, mpsc::UnboundedReceiver<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let _ = sender.send(stream);
        }
    });
    (address, receiver)
}

fn requests(target: SocketAddr) -> [(&'static str, Vec<u8>, &'static [u8]); 2] {
    let IpAddr::V4(ip) = target.ip() else {
        unreachable!()
    };
    let mut socks = vec![5, 1, 0, 5, 1, 0, 1];
    socks.extend_from_slice(&ip.octets());
    socks.extend_from_slice(&target.port().to_be_bytes());
    let http = format!("CONNECT {target} HTTP/1.1\r\n\r\n").into_bytes();
    [
        ("SOCKS5", socks, &[5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
        ("HTTP", http, b"HTTP/1.1 200 OK\r\n"),
    ]
}

async fn send(proxy: &LocalProxy, bytes: &[u8]) -> TcpStream {
    let mut client = TcpStream::connect(proxy.address()).await.unwrap();
    client.write_all(bytes).await.unwrap();
    client
}

async fn starts_with(client: &mut TcpStream, expected: &[u8]) -> bool {
    let mut answer = vec![0; expected.len()];
    let read = timeout(PATIENCE, client.read_exact(&mut answer)).await;
    matches!(read, Ok(Ok(_))) && answer == expected
}

/// Waits for the other side to close, discarding what it sends first.
async fn closes(stream: &mut TcpStream) -> bool {
    let mut rest = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut rest))
        .await
        .is_ok()
}

#[tokio::test]
async fn open_tunnels_count_towards_the_client_limit() {
    let (address, mut accepted) = server().await;
    for (case, request, success) in requests(address) {
        let proxy = proxy(Limits {
            clients: 2,
            ..Limits::default()
        })
        .await;
        let mut first = send(&proxy, &request).await;
        let mut second = send(&proxy, &request).await;
        assert!(starts_with(&mut first, success).await, "{case}");
        assert!(starts_with(&mut second, success).await, "{case}");
        let upstream = accepted.recv().await.unwrap();
        accepted.recv().await.unwrap();

        let mut third = send(&proxy, &request).await;
        let early = timeout(SOON, third.read_u8()).await;
        assert!(early.is_err(), "{case}: served beyond the limit");
        // Closing any tunnel makes room.
        drop(upstream);
        drop(first);
        drop(second);
        assert!(starts_with(&mut third, success).await, "{case}");
        accepted.recv().await.unwrap();
    }
}

#[tokio::test]
async fn slow_clients_are_disconnected() {
    let proxy = proxy(Limits {
        client_timeout: SOON,
        ..Limits::default()
    })
    .await;
    for partial in [
        &b""[..],
        b"\x05",
        b"\x05\x01\x00",
        b"\x05\x01\x00\x05\x01\x00\x03\x09site",
        b"G",
        b"CONNECT site.test:443 HTTP/1.1\r\nHost:",
    ] {
        let mut client = send(&proxy, partial).await;
        assert!(closes(&mut client).await, "{partial:?}");
    }
    // A connection left idle after a complete exchange.
    let mut client = send(&proxy, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(starts_with(&mut client, b"HTTP/1.1 400").await);
    assert!(closes(&mut client).await);
}

#[tokio::test]
async fn idle_tunnels_stay_open_until_one_side_finishes() {
    let (address, mut accepted) = server().await;
    let proxy = proxy(Limits {
        client_timeout: SOON,
        half_open_timeout: SOON,
        ..Limits::default()
    })
    .await;
    for (case, request, success) in requests(address) {
        let mut client = send(&proxy, &request).await;
        assert!(starts_with(&mut client, success).await, "{case}");
        let mut upstream = accepted.recv().await.unwrap();
        tokio::time::sleep(SOON * 3).await;
        client.write_all(b"still here").await.unwrap();
        assert!(starts_with(&mut upstream, b"still here").await, "{case}");

        // The client leaves, and the upstream never reacts.
        drop(client);
        assert!(closes(&mut upstream).await, "{case}");
        assert!(released(&proxy).await, "{case}: tunnel leaked");
    }
}

/// Whether only the accept loop is left running.
async fn released(proxy: &LocalProxy) -> bool {
    timeout(PATIENCE, async {
        while proxy.tasks.len() > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn half_closed_tunnels_survive_while_data_flows() {
    let (address, mut accepted) = server().await;
    let proxy = proxy(Limits {
        half_open_timeout: SOON,
        ..Limits::default()
    })
    .await;
    let [(_, request, success), _] = requests(address);
    let mut client = send(&proxy, &request).await;
    assert!(starts_with(&mut client, success).await);
    client.shutdown().await.unwrap();
    let mut upstream = accepted.recv().await.unwrap();
    assert!(closes(&mut upstream).await);
    // Longer in total than the timeout, but never silent for that long.
    for _ in 0..6 {
        tokio::time::sleep(SOON / 3).await;
        upstream.write_all(b"data").await.unwrap();
        assert!(starts_with(&mut client, b"data").await);
    }
}

#[tokio::test]
async fn stopping_and_dropping_release_everything() {
    let (address, mut accepted) = server().await;
    for graceful in [true, false] {
        let limits = Limits {
            client_timeout: NEVER,
            half_open_timeout: NEVER,
            ..Limits::default()
        };
        let proxy = proxy(limits).await;
        let tasks = proxy.tasks.clone();
        let mut streams = vec![send(&proxy, b"").await, send(&proxy, b"\x05").await];
        for (case, request, success) in requests(address) {
            let mut client = send(&proxy, &request).await;
            assert!(starts_with(&mut client, success).await, "{case}");
            streams.push(client);
            streams.push(accepted.recv().await.unwrap());
        }
        if graceful {
            timeout(PATIENCE, proxy.shutdown()).await.unwrap();
        } else {
            drop(proxy);
            tasks.close();
            timeout(PATIENCE, tasks.wait()).await.unwrap();
        }
        assert!(tasks.is_empty());
        for stream in &mut streams {
            assert!(closes(stream).await);
        }
    }
}

#[test]
fn debug_output_never_contains_credentials() {
    let auth = LocalProxyAuth::new("alice", &Secret::new("hunter2")).unwrap();
    let text = format!("{auth:?}");
    assert!(!text.contains("alice") && !text.contains("hunter2") && !text.contains(&*auth.basic));
}
