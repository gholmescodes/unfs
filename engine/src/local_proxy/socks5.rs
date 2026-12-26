//! SOCKS5 server side: RFC 1928, with RFC 1929 passwords. `CONNECT` only.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

use super::{CLIENT_TIMEOUT, Shared, relay};
use crate::{EngineError, Host, Target};

pub(super) const VERSION: u8 = 5;

const NO_AUTH: u8 = 0;
const PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;

const SUCCEEDED: u8 = 0;
const GENERAL_FAILURE: u8 = 1;
const NOT_ALLOWED: u8 = 2;
const HOST_UNREACHABLE: u8 = 4;
const CONNECTION_REFUSED: u8 = 5;
const COMMAND_NOT_SUPPORTED: u8 = 7;
const ADDRESS_NOT_SUPPORTED: u8 = 8;

pub(super) async fn serve(mut stream: TcpStream, shared: &Shared) -> io::Result<()> {
    let target = timeout(CLIENT_TIMEOUT, handshake(&mut stream, shared))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let target = match target {
        Ok(target) => target,
        Err(code) => return reply(&mut stream, code).await,
    };
    match shared.engine.connect(&target).await {
        Ok(upstream) => {
            reply(&mut stream, SUCCEEDED).await?;
            relay(stream, upstream).await;
            Ok(())
        }
        Err(error) => reply(&mut stream, reply_code(&error)).await,
    }
}

/// Returns the requested destination, or the reply code to refuse it with.
async fn handshake(stream: &mut TcpStream, shared: &Shared) -> io::Result<Result<Target, u8>> {
    let [_version, count] = read(stream).await?;
    let mut methods = vec![0; count.into()];
    stream.read_exact(&mut methods).await?;
    let method = match &shared.auth {
        Some(_) => PASSWORD,
        None => NO_AUTH,
    };
    if !methods.contains(&method) {
        stream.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.write_all(&[VERSION, method]).await?;
    if let Some(auth) = &shared.auth {
        let [version] = read(stream).await?;
        if version != 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let username = read_field(stream).await?;
        let password = read_field(stream).await?;
        let accepted = auth.accepts(&username, &password);
        stream.write_all(&[1, u8::from(!accepted)]).await?;
        if !accepted {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }

    let [version, command, _reserved, address_type] = read(stream).await?;
    if version != VERSION {
        return Err(io::ErrorKind::InvalidData.into());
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
        _ => return Ok(Err(ADDRESS_NOT_SUPPORTED)),
    };
    let port = u16::from_be_bytes(read(stream).await?);
    if command != 1 {
        return Ok(Err(COMMAND_NOT_SUPPORTED));
    }
    Ok(host
        .and_then(|host| Target::from_host(host, port).ok())
        .ok_or(GENERAL_FAILURE))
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

async fn reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    // The bound address is not known when an upstream proxy is used, so it is
    // always reported as 0.0.0.0:0. Clients ignore it for CONNECT.
    stream
        .write_all(&[VERSION, code, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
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
