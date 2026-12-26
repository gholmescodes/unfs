//! Simple HTTP requests along the configured route, with timings for each step.
//! Meant for connectivity checks and diagnostics, not as a general HTTP client.

use std::time::Instant;

use http::header::{ACCEPT, CONNECTION, HOST, PROXY_AUTHORIZATION, USER_AGENT};
use http::{HeaderMap, Request, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use thiserror::Error;
use tokio::time::timeout;
use url::Url;

use crate::dns::millis;
use crate::transport::BoxedStream;
use crate::{Engine, EngineError, HttpForwarding, RouteInfo, Target};

/// Enough to prove that data flows, without downloading large files.
const MAX_BODY: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum CheckError {
    #[error("the URL must be http:// or https://, with a host and no user name or password")]
    InvalidUrl,
    #[error("the check timed out")]
    Timeout,
    #[error(transparent)]
    Engine(#[from] EngineError),
    #[error("HTTP request failed: {0}")]
    Http(String),
}

impl CheckError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidUrl => "invalid_url",
            Self::Timeout => "timeout",
            Self::Engine(error) => error.code(),
            Self::Http(_) => "http_failed",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckTimings {
    /// DNS, TCP and any proxy handshake.
    pub connect_ms: f64,
    /// From sending the request to receiving the response headers.
    pub response_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    /// Any status means the server was reached; redirects are not followed.
    pub http_status: u16,
    /// Stops counting at 64 KiB.
    pub body_bytes: usize,
    pub route: RouteInfo,
    pub timings: CheckTimings,
}

/// A response from [`Engine::get`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// Redirects are not followed.
    pub status: u16,
    pub headers: HeaderMap,
    /// The first 64 KiB of the body.
    pub body: Vec<u8>,
    pub route: RouteInfo,
    pub timings: CheckTimings,
}

impl Engine {
    /// Fetches `url` over the configured route and reports how it went.
    pub async fn check(&self, url: &str) -> Result<CheckReport, CheckError> {
        let response = self.get(url).await?;
        Ok(CheckReport {
            http_status: response.status,
            body_bytes: response.body.len(),
            route: response.route,
            timings: response.timings,
        })
    }

    /// Sends one `GET` request and returns the response.
    pub async fn get(&self, url: &str) -> Result<HttpResponse, CheckError> {
        let url = Url::parse(url).map_err(|_| CheckError::InvalidUrl)?;
        let tls = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(CheckError::InvalidUrl),
        };
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return Err(CheckError::InvalidUrl);
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(CheckError::InvalidUrl);
        }
        let target = Target::new(host, port).map_err(|_| CheckError::InvalidUrl)?;
        timeout(self.check_timeout(), self.fetch(&url, &target, tls))
            .await
            .map_err(|_| CheckError::Timeout)?
    }

    async fn fetch(
        &self,
        url: &Url,
        target: &Target,
        tls: bool,
    ) -> Result<HttpResponse, CheckError> {
        let started = Instant::now();
        let (stream, route, forwarding): (BoxedStream, _, _) = if tls {
            let (stream, route) = self.connect_tls(target, &[b"http/1.1"]).await?;
            (Box::new(stream), route, None)
        } else {
            let connection = self.connect_http(target).await?;
            let route = connection.route.clone();
            let forwarding = connection.http_forwarding.clone();
            (Box::new(connection), route, forwarding)
        };
        let http_error = |error: &dyn ToString| CheckError::Http(error.to_string());
        let request = request(url, target, forwarding).map_err(|e| http_error(&e))?;

        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| http_error(&e))?;
        let exchange = async {
            let sent = Instant::now();
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| http_error(&e))?;
            let response_ms = millis(sent.elapsed());
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let mut incoming = response.into_body();
            let mut body = Vec::new();
            while body.len() < MAX_BODY {
                let Some(frame) = incoming.frame().await else {
                    break;
                };
                let frame = frame.map_err(|e| http_error(&e))?;
                body.extend_from_slice(frame.data_ref().map_or(&[], Bytes::as_ref));
            }
            body.truncate(MAX_BODY);
            Ok(HttpResponse {
                status,
                headers,
                body,
                timings: CheckTimings {
                    connect_ms: route.connect_ms,
                    response_ms,
                    total_ms: millis(started.elapsed()),
                },
                route,
            })
        };
        // Driving the connection here, rather than in a spawned task, means it
        // closes as soon as the check ends or is cancelled.
        tokio::pin!(exchange);
        tokio::select! {
            result = &mut exchange => result,
            _ = connection => exchange.await,
        }
    }
}

fn request(
    url: &Url,
    target: &Target,
    forwarding: Option<HttpForwarding>,
) -> Result<Request<Empty<Bytes>>, http::Error> {
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
    let uri: Uri = match &forwarding {
        Some(_) => format!("http://{target}{path}").parse()?,
        None => path.parse()?,
    };
    let mut request = Request::get(uri)
        .header(HOST, authority)
        .header(USER_AGENT, concat!("unfs/", env!("CARGO_PKG_VERSION")))
        .header(ACCEPT, "*/*")
        .header(CONNECTION, "close");
    if let Some(value) = forwarding.and_then(|f| f.proxy_authorization) {
        request = request.header(PROXY_AUTHORIZATION, value);
    }
    request.body(Empty::new())
}
