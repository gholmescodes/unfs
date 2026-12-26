//! SOCKS5 `CONNECT` (RFC 1928) with user name/password authentication
//! (RFC 1929).

use std::net::IpAddr;

use crate::transport::BoxedStream;
use crate::{Host, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use super::{Credentials, ProxyError};

const VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const NO_AUTH: u8 = 0x00;
const USER_PASS: u8 = 0x02;
const NONE_ACCEPTABLE: u8 = 0xff;
const CONNECT: u8 = 1;
const ADDR_V4: u8 = 1;
const ADDR_NAME: u8 = 3;
const ADDR_V6: u8 = 4;

pub(crate) async fn handshake(
    mut stream: BoxedStream,
    target: &Target,
    credentials: Option<&Credentials>,
) -> Result<BoxedStream, ProxyError> {
    // With credentials configured, offer only authenticated access. Offering
    // both would let the proxy quietly skip the authentication the user set up.
    let method = if credentials.is_some() {
        USER_PASS
    } else {
        NO_AUTH
    };
    stream.write_all(&[VERSION, 1, method]).await?;
    stream.flush().await?;
    let mut choice = [0; 2];
    stream.read_exact(&mut choice).await?;
    match choice {
        [VERSION, chosen] if chosen == method => {}
        [VERSION, NONE_ACCEPTABLE] if credentials.is_some() => {
            return Err(ProxyError::AuthenticationRejected);
        }
        [VERSION, NONE_ACCEPTABLE] => return Err(ProxyError::AuthenticationRequired),
        [VERSION, _] => return Err(ProxyError::Protocol("chose a method that was not offered")),
        _ => return Err(ProxyError::Protocol("not a SOCKS5 server")),
    }
    if let Some(credentials) = credentials {
        authenticate(&mut stream, credentials).await?;
    }
    request(&mut stream, target).await?;
    Ok(stream)
}

async fn authenticate(
    stream: &mut BoxedStream,
    credentials: &Credentials,
) -> Result<(), ProxyError> {
    let mut message = Zeroizing::new(Vec::with_capacity(513));
    message.push(AUTH_VERSION);
    push_field(&mut message, credentials.username.as_bytes())?;
    push_field(&mut message, credentials.password.expose().as_bytes())?;
    stream.write_all(&message).await?;
    stream.flush().await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    match reply {
        [AUTH_VERSION, 0] => Ok(()),
        [AUTH_VERSION, _] => Err(ProxyError::AuthenticationRejected),
        _ => Err(ProxyError::Protocol("invalid authentication reply")),
    }
}

async fn request(stream: &mut BoxedStream, target: &Target) -> Result<(), ProxyError> {
    let mut message = vec![VERSION, CONNECT, 0];
    match target.host() {
        Host::Ip(IpAddr::V4(ip)) => {
            message.push(ADDR_V4);
            message.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            message.push(ADDR_V6);
            message.extend_from_slice(&ip.octets());
        }
        Host::Name(name) => {
            message.push(ADDR_NAME);
            push_field(&mut message, name.as_bytes())?;
        }
    }
    message.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&message).await?;
    stream.flush().await?;

    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    let [VERSION, reply, 0, address_type] = head else {
        return Err(ProxyError::Protocol("invalid reply"));
    };
    if reply != 0 {
        return Err(refusal(reply));
    }
    // The bound address is of no use to us, but must be read off the stream.
    let length = match address_type {
        ADDR_V4 => 4,
        ADDR_V6 => 16,
        ADDR_NAME => usize::from(stream.read_u8().await?),
        _ => return Err(ProxyError::Protocol("unknown address type")),
    };
    let mut discarded = [0; 255 + 2];
    stream.read_exact(&mut discarded[..length + 2]).await?;
    Ok(())
}

fn push_field(message: &mut Vec<u8>, value: &[u8]) -> Result<(), ProxyError> {
    let length =
        u8::try_from(value.len()).map_err(|_| ProxyError::Protocol("field is too long to send"))?;
    message.push(length);
    message.extend_from_slice(value);
    Ok(())
}

fn refusal(reply: u8) -> ProxyError {
    let reason = match reply {
        1 => "general failure",
        2 => "not allowed by the proxy's rules",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "expired in transit",
        7 => return ProxyError::Protocol("the proxy does not support CONNECT"),
        8 => return ProxyError::Protocol("the proxy does not support this address type"),
        _ => "unknown reason",
    };
    ProxyError::TargetUnreachable(reason.into())
}
