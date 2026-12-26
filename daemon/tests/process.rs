//! Runs the real `unfs` binary.
#![allow(clippy::unwrap_used)] // A panic is the right way for a test helper to fail.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "test-token-test-token-test-token";

fn unfs(config: &str) -> (Command, tempfile::NamedTempFile) {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(config.as_bytes()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_unfs"));
    command
        .env_remove("UNFS_API_TOKEN")
        .env_remove("UNFS_LOG")
        .arg("--config")
        .arg(file.path());
    (command, file)
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn serves_the_api_and_stops_cleanly_on_sigterm() {
    let (mut command, _file) = unfs(
        "api.listen = '127.0.0.1:0'\n\
         [local_proxy]\nlisten = '127.0.0.1:0'\n\
         auth = { username = 'u', password_ref = 'env:UNFS_SECRET_LOCAL' }",
    );
    let child = command
        .env("UNFS_SECRET_LOCAL", "local-password")
        .env("UNFS_LOG", "trace")
        .arg("run")
        .env("UNFS_API_TOKEN", TOKEN)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Killed(child);
    let mut log = BufReader::new(child.0.stderr.take().unwrap());
    let mut seen = String::new();
    let mut proxy = None;
    let address = loop {
        let mut line = String::new();
        assert_ne!(log.read_line(&mut line).unwrap(), 0, "exited early: {seen}");
        seen.push_str(&line);
        let entry: serde_json::Value = serde_json::from_str(&line).unwrap();
        if let Some(address) = entry["fields"]["proxy_address"].as_str() {
            proxy = Some(address.to_owned());
        }
        if let Some(address) = entry["fields"]["address"].as_str() {
            break address.to_owned();
        }
    };
    let mut stream = TcpStream::connect(&address).unwrap();
    write!(
        stream,
        "GET /api/v1/status HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains(r#""state":"running""#), "{response}");

    // Fetches the API through the local proxy, using `u:local-password`.
    let mut stream = TcpStream::connect(proxy.unwrap()).unwrap();
    write!(
        stream,
        "GET http://{address}/health HTTP/1.1\r\nHost: {address}\r\nProxy-Authorization: Basic dTpsb2NhbC1wYXNzd29yZA==\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let pid = child.0.id().to_string();
    assert!(Command::new("kill").arg(&pid).status().unwrap().success());
    assert!(child.0.wait().unwrap().success());
    log.read_to_string(&mut seen).unwrap();
    assert!(seen.contains("engine stopped"));
    assert!(!seen.contains(TOKEN), "the token must not be logged");
    assert!(!seen.contains("local-password") && !seen.contains("dTpsb2NhbC1wYXNzd29yZA"));
}

#[test]
fn refuses_unsafe_or_invalid_startup() {
    let run = |config: &str, token: Option<&str>| {
        let (mut command, _file) = unfs(config);
        if let Some(token) = token {
            command.env("UNFS_API_TOKEN", token);
        }
        let output = command.arg("run").output().unwrap();
        assert!(!output.status.success());
        stderr(&output)
    };
    assert!(run("api.listen = '0.0.0.0:0'", Some(TOKEN)).contains("loopback"));
    assert!(run("api.listen = '127.0.0.1:0'", Some("short")).contains("at least 32"));
    assert!(run("api.listen = '127.0.0.1:0'", None).contains("UNFS_API_TOKEN"));
    let open = "api.listen = '127.0.0.1:0'\nlocal_proxy.listen = '0.0.0.0:0'";
    assert!(run(open, Some(TOKEN)).contains("loopback"));
    let missing = "api.listen = '127.0.0.1:0'\n[local_proxy]\nlisten = '127.0.0.1:0'\n\
                   auth = { username = 'u', password_ref = 'env:UNFS_SECRET_ABSENT' }";
    assert!(run(missing, Some(TOKEN)).contains("not available"));
    assert!(run("engine.routing.default = ['proxy:x']", Some(TOKEN)).contains("unknown proxy"));
}

#[test]
fn validate_prints_the_effective_configuration() {
    let (mut command, _file) = unfs("engine.timeouts.dns_ms = 77");
    let output = command.arg("validate").output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let printed = String::from_utf8(output.stdout).unwrap();
    assert!(printed.contains("dns_ms = 77") && printed.contains("127.0.0.1:7878"));
}

#[test]
fn stops_promptly_despite_open_tunnels_and_stuck_clients() {
    let (mut command, _file) =
        unfs("api.listen = '127.0.0.1:0'\n[local_proxy]\nlisten = '127.0.0.1:0'");
    let child = command
        .arg("run")
        .env("UNFS_API_TOKEN", TOKEN)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Killed(child);
    let mut log = BufReader::new(child.0.stderr.take().unwrap());
    let mut proxy = None;
    let api = loop {
        let mut line = String::new();
        assert_ne!(log.read_line(&mut line).unwrap(), 0, "exited early");
        let entry: serde_json::Value = serde_json::from_str(&line).unwrap();
        let field = |name: &str| entry["fields"][name].as_str().map(str::to_owned);
        proxy = proxy.or(field("proxy_address"));
        if let Some(address) = field("address") {
            break address;
        }
    };

    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut tunnel = TcpStream::connect(proxy.unwrap()).unwrap();
    let target = server.local_addr().unwrap();
    write!(tunnel, "CONNECT {target} HTTP/1.1\r\n\r\n").unwrap();
    let mut answer = [0; 12];
    tunnel.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"HTTP/1.1 200");
    // Never finishes its request.
    let mut stuck = TcpStream::connect(api).unwrap();
    write!(stuck, "GET /health HTTP/1.1\r\nHost:").unwrap();
    std::thread::sleep(Duration::from_millis(200));

    let pid = child.0.id().to_string();
    assert!(Command::new("kill").arg(&pid).status().unwrap().success());
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "still running");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success());
}
