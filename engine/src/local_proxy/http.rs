//! HTTP proxy server side: `CONNECT` tunnels, and forwarding of plain
//! `http://` requests.

use std::convert::Infallible;
use std::sync::Arc;

use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE,
    TRANSFER_ENCODING, UPGRADE,
};
use http::uri::Scheme;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;

use super::{Shared, relay};
use crate::{EngineError, Target};

type Body = BoxBody<Bytes, hyper::Error>;

/// Headers about a single connection, which a proxy must not pass on.
const HOP_BY_HOP: [HeaderName; 8] = [
    CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION,
    TE,
    TRANSFER_ENCODING,
    UPGRADE,
];

pub(super) async fn serve(stream: TcpStream, shared: Arc<Shared>, permit: OwnedSemaphorePermit) {
    let client_timeout = shared.limits.client_timeout;
    let permit = Arc::new(permit);
    let service = service_fn(move |request| {
        let (shared, permit) = (shared.clone(), permit.clone());
        async move { Ok::<_, Infallible>(handle(request, &shared, permit).await) }
    });
    let result = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(client_timeout)
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
    if result.is_err() {
        tracing::debug!("HTTP client failed");
    }
}

async fn handle(
    request: Request<Incoming>,
    shared: &Shared,
    permit: Arc<OwnedSemaphorePermit>,
) -> Response<Body> {
    if let Some(auth) = &shared.auth {
        let accepted = request
            .headers()
            .get(PROXY_AUTHORIZATION)
            .is_some_and(|value| auth.accepts_basic(value.as_bytes()));
        if !accepted {
            let mut response = refuse(
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                "proxy_auth_required",
            );
            response.headers_mut().insert(
                PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"unfs\""),
            );
            return response;
        }
    }
    if request.method() == Method::CONNECT {
        connect(request, shared, permit).await
    } else {
        forward(request, shared).await
    }
}

async fn connect(
    request: Request<Incoming>,
    shared: &Shared,
    permit: Arc<OwnedSemaphorePermit>,
) -> Response<Body> {
    // Only `host:port` is valid here, not a URL.
    let target = match request.uri().scheme() {
        None => target(request.uri(), None),
        Some(_) => None,
    };
    let Some(target) = target else {
        return refuse(StatusCode::BAD_REQUEST, "invalid_target");
    };
    let upstream = match shared.engine.connect(&target).await {
        Ok(upstream) => upstream,
        Err(error) => return refuse_with(&error),
    };
    let half_open_timeout = shared.limits.half_open_timeout;
    shared.spawn(async move {
        // Completes once the response below has been sent.
        if let Ok(client) = hyper::upgrade::on(request).await {
            relay(TokioIo::new(client), upstream, half_open_timeout).await;
        }
        // `serve` returns when the tunnel opens, but the client still counts.
        drop(permit);
    });
    Response::new(empty())
}

async fn forward(mut request: Request<Incoming>, shared: &Shared) -> Response<Body> {
    // A request without a scheme was meant for a web server, not a proxy. This
    // also stops web pages from reaching the proxy as if it were a website.
    if request.uri().scheme() != Some(&Scheme::HTTP) {
        return refuse(StatusCode::BAD_REQUEST, "not_a_proxy_request");
    }
    let Some(target) = target(request.uri(), Some(80)) else {
        return refuse(StatusCode::BAD_REQUEST, "invalid_target");
    };
    if !is_only_chunked(request.headers()) {
        return refuse(StatusCode::NOT_IMPLEMENTED, "unsupported_transfer_encoding");
    }
    let connection = match shared.engine.connect_http(&target).await {
        Ok(connection) => connection,
        Err(error) => return refuse_with(&error),
    };

    let authority = target.to_string();
    let host = authority.strip_suffix(":80").unwrap_or(&authority);
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    let uri = match &connection.http_forwarding {
        Some(_) => format!("http://{host}{path}").parse::<Uri>(),
        None => path.parse(),
    };
    let (Ok(uri), Ok(host)) = (uri, HeaderValue::from_str(host)) else {
        return refuse(StatusCode::BAD_REQUEST, "invalid_target");
    };
    *request.uri_mut() = uri;
    *request.version_mut() = Version::HTTP_11;
    let headers = request.headers_mut();
    strip_hop_by_hop(headers);
    // The URL decides where the request goes, whatever the client's Host says.
    headers.insert(HOST, host);
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    let forwarding = connection.http_forwarding.clone();
    if let Some(value) = forwarding.and_then(|f| f.proxy_authorization) {
        headers.insert(PROXY_AUTHORIZATION, value);
    }

    let handshake = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .handshake(TokioIo::new(connection))
        .await;
    let Ok((mut sender, driver)) = handshake else {
        return refuse(StatusCode::BAD_GATEWAY, "http_failed");
    };
    shared.spawn(async move {
        // The outcome reaches the client through the response or its body.
        let _ = driver.await;
    });
    match sender.send_request(request).await {
        // Upgrades are never requested, so an upstream must not switch.
        Ok(response)
            if response.status() != StatusCode::SWITCHING_PROTOCOLS
                && is_only_chunked(response.headers()) =>
        {
            let mut response = response.map(BodyExt::boxed);
            *response.version_mut() = Version::HTTP_11;
            strip_hop_by_hop(response.headers_mut());
            response
        }
        _ => refuse(StatusCode::BAD_GATEWAY, "http_failed"),
    }
}

fn target(uri: &Uri, default_port: Option<u16>) -> Option<Target> {
    let authority = uri.authority()?;
    // Credentials in a URL are obsolete, and mostly used to disguise the host.
    if authority.as_str().contains('@') {
        return None;
    }
    let port = match authority.port() {
        Some(port) => port.as_str().parse().ok()?,
        // `port` is also `None` for an invalid port, such as 99999.
        None if authority.as_str() == authority.host() => default_port?,
        None => return None,
    };
    Target::new(authority.host(), port).ok()
}

/// Whether the body can be passed on after removing `Transfer-Encoding`. Hyper
/// undoes chunking, but would leave any other encoding in place unannounced.
fn is_only_chunked(headers: &HeaderMap) -> bool {
    headers.get_all(TRANSFER_ENCODING).iter().all(|value| {
        value
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(b"chunked")
    })
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        // Dropping these would change what the message means or how long it is.
        .filter(|name| *name != CONTENT_LENGTH && *name != HOST)
        .collect();
    // A length next to a transfer encoding is invalid, and a classic way to
    // make two servers disagree on where a message ends.
    if headers.contains_key(TRANSFER_ENCODING) {
        headers.remove(CONTENT_LENGTH);
    }
    for name in HOP_BY_HOP.iter().chain(&named) {
        headers.remove(name);
    }
}

fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn refuse(status: StatusCode, code: &str) -> Response<Body> {
    let text = format!("UNFS could not complete this request: {code}\n");
    let body = Full::new(Bytes::from(text))
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    response
}

fn refuse_with(error: &EngineError) -> Response<Body> {
    let status = match error {
        EngineError::Routing(_) => StatusCode::FORBIDDEN,
        EngineError::NotRunning | EngineError::Superseded => StatusCode::SERVICE_UNAVAILABLE,
        _ => match error.code() {
            "egress_blocked" => StatusCode::SERVICE_UNAVAILABLE,
            "timeout" | "proxy_timeout" => StatusCode::GATEWAY_TIMEOUT,
            _ => StatusCode::BAD_GATEWAY,
        },
    };
    refuse(status, error.code())
}
