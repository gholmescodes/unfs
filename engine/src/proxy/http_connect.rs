//! HTTP `CONNECT` (RFC 9110 §9.3.6).

use crate::Target;
use crate::transport::BoxedStream;
use http::HeaderValue;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::ProxyError;

const MAX_RESPONSE_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;

pub(crate) async fn handshake(
    mut stream: BoxedStream,
    target: &Target,
    authorization: Option<HeaderValue>,
) -> Result<BoxedStream, ProxyError> {
    // `Target` only holds validated hosts, so this cannot inject headers.
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n").into_bytes();
    if let Some(value) = &authorization {
        request.extend_from_slice(b"Proxy-Authorization: ");
        request.extend_from_slice(value.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    stream.write_all(&request).await?;
    stream.flush().await?;

    // The destination may speak first, so bytes after the response head belong
    // to the tunnel. BufReader keeps them for whoever reads the stream next.
    let mut stream = BufReader::new(stream);
    let status = loop {
        let status = read_response_head(&mut stream).await?;
        // Skip interim 1xx responses.
        if !(100..200).contains(&status) {
            break status;
        }
    };
    match status {
        200..=299 => Ok(Box::new(stream)),
        407 if authorization.is_some() => Err(ProxyError::AuthenticationRejected),
        407 => Err(ProxyError::AuthenticationRequired),
        _ => Err(ProxyError::TargetUnreachable(format!("HTTP {status}"))),
    }
}

async fn read_response_head(stream: &mut BufReader<BoxedStream>) -> Result<u16, ProxyError> {
    let mut head = Vec::new();
    loop {
        let available = stream.fill_buf().await?;
        if available.is_empty() {
            return Err(ProxyError::Protocol("connection closed during handshake"));
        }
        // Consume one line at a time so nothing past the head is taken.
        let line_end = available.iter().position(|&b| b == b'\n').map(|i| i + 1);
        let taken = line_end.unwrap_or(available.len());
        head.extend_from_slice(&available[..taken]);
        stream.consume(taken);
        if head.len() > MAX_RESPONSE_HEAD {
            return Err(ProxyError::Protocol("response head is too large"));
        }
        if line_end.is_none() {
            continue;
        }
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut response = httparse::Response::new(&mut headers);
        match response.parse(&head) {
            Ok(httparse::Status::Complete(_)) => {
                return response
                    .code
                    .ok_or(ProxyError::Protocol("missing status code"));
            }
            Ok(httparse::Status::Partial) => {}
            Err(_) => return Err(ProxyError::Protocol("not an HTTP response")),
        }
    }
}
