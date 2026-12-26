//! SOCKS5 server side: RFC 1928, with RFC 1929 passwords. `CONNECT` only.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::{Shared, relay};
use crate::{EngineError, Host, Target};

pub(super) const VERSION: u8 = 5;

const NO_AUTH: u8 = 0;
const PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
/// Version of the password exchange, which is numbered separately.
const PASSWORD_VERSION: u8 = 1;

const CONNECT: u8 = 1;

const SUCCEEDED: u8 = 0;
const GENERAL_FAILURE: u8 = 1;
const NOT_ALLOWED: u8 = 2;
const HOST_UNREACHABLE: u8 = 4;
const CONNECTION_REFUSED: u8 = 5;
const COMMAND_NOT_SUPPORTED: u8 = 7;
const ADDRESS_NOT_SUPPORTED: u8 = 8;

/// How long to wait for a refused client to disconnect.
const LINGER: Duration = Duration::from_secs(1);

/// Why a handshake did not produce a destination.
enum Failure {
    /// Send these bytes, then disconnect.
    Refused(Vec<u8>),
    /// The client disconnected.
    Io(io::Error),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(super) async fn serve(mut stream: TcpStream, shared: &Shared) -> io::Result<()> {
    let limits = shared.limits;
    let target = match timeout(limits.client_timeout, handshake(&mut stream, shared)).await {
        Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        Ok(Err(Failure::Io(error))) => return Err(error),
        Ok(Err(Failure::Refused(answer))) => return refuse(stream, &answer).await,
        Ok(Ok(target)) => target,
    };
    let connected = tokio::select! {
        connected = shared.engine.connect(&target) => connected,
        () = disconnected(&stream) => return Err(io::ErrorKind::ConnectionAborted.into()),
    };
    match connected {
        Ok(upstream) => {
            stream.write_all(&reply(SUCCEEDED)).await?;
            relay(stream, upstream, limits.half_open_timeout).await;
            Ok(())
        }
        Err(error) => refuse(stream, &reply(reply_code(&error))).await,
    }
}

async fn handshake(stream: &mut TcpStream, shared: &Shared) -> Result<Target, Failure> {
    let [version, count] = read(stream).await?;
    if version != VERSION {
        // Not SOCKS5, so there is no answer the client would understand.
        return Err(Failure::Refused(Vec::new()));
    }
    let mut methods = vec![0; count.into()];
    stream.read_exact(&mut methods).await?;
    let method = match &shared.auth {
        Some(_) => PASSWORD,
        None => NO_AUTH,
    };
    if !methods.contains(&method) {
        return Err(Failure::Refused(vec![VERSION, NO_ACCEPTABLE_METHOD]));
    }
    stream.write_all(&[VERSION, method]).await?;

    if let Some(auth) = &shared.auth {
        let [version] = read(stream).await?;
        if version != PASSWORD_VERSION {
            return Err(Failure::Refused(vec![PASSWORD_VERSION, 1]));
        }
        let username = read_field(stream).await?;
        let password = read_field(stream).await?;
        if !auth.accepts(&username, &password) {
            return Err(Failure::Refused(vec![PASSWORD_VERSION, 1]));
        }
        stream.write_all(&[PASSWORD_VERSION, 0]).await?;
    }

    let refused = |code| Failure::Refused(reply(code).into());
    let [version, command, reserved, address_type] = read(stream).await?;
    if version != VERSION || reserved != 0 {
        return Err(refused(GENERAL_FAILURE));
    }
    if command != CONNECT {
        return Err(refused(COMMAND_NOT_SUPPORTED));
    }
    let host = match address_type {
        1 => Some(Host::Ip(Ipv4Addr::from(read::<4>(stream).await?).into())),
        3 => {
            let name = read_field(stream).await?;
            std::str::from_utf8(&name)
                .ok()
                .and_then(|name| Host::parse(name).ok())
        }
        4 => Some(Host::Ip(Ipv6Addr::from(read::<16>(stream).await?).into())),
        _ => return Err(refused(ADDRESS_NOT_SUPPORTED)),
    };
    let port = u16::from_be_bytes(read(stream).await?);
    host.and_then(|host| Target::from_host(host, port).ok())
        .ok_or_else(|| refused(GENERAL_FAILURE))
}

/// Sends a final answer and disconnects.
///
/// Closing a socket that still has unread input resets the connection, which
/// can destroy the answer before the client sees it. So the input is discarded
/// until the client disconnects too.
async fn refuse(mut stream: TcpStream, answer: &[u8]) -> io::Result<()> {
    stream.write_all(answer).await?;
    stream.shutdown().await?;
    let discard = async {
        let mut buffer = [0; 1024];
        while matches!(stream.read(&mut buffer).await, Ok(1..)) {}
    };
    let _ = timeout(LINGER, discard).await;
    Ok(())
}

/// Completes if the client disconnects. A client that has already sent data for
/// the destination is taken to be still there.
async fn disconnected(stream: &TcpStream) {
    if let Ok(1..) = stream.peek(&mut [0]).await {
        std::future::pending().await
    }
}

async fn read<const N: usize>(stream: &mut TcpStream) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn read_field(stream: &mut TcpStream) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut field = Zeroizing::new(vec![0; stream.read_u8().await?.into()]);
    stream.read_exact(&mut field).await?;
    Ok(field)
}

/// The bound address is not known when an upstream proxy is used, so it is always
/// given as 0.0.0.0:0. Clients ignore it for `CONNECT`.
fn reply(code: u8) -> [u8; 10] {
    [VERSION, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

fn reply_code(error: &EngineError) -> u8 {
    match error {
        EngineError::Routing(_) | EngineError::Blocked(_) => NOT_ALLOWED,
        EngineError::AllRoutesFailed(attempts) => match attempts.last().map(|a| a.code) {
            Some("connection_refused") => CONNECTION_REFUSED,
            Some("egress_blocked") => NOT_ALLOWED,
            _ => HOST_UNREACHABLE,
        },
        _ => GENERAL_FAILURE,
    }
}
