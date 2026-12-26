//! Local HTTP management API.
//!
//! Three layers protect it. It only listens on loopback. Every request must
//! name a loopback host, which defeats DNS rebinding from web pages. And
//! everything except `/health` needs the bearer token, which keeps out other
//! users and programs on the same machine.

use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, HOST, WWW_AUTHENTICATE};
use axum::http::uri::Authority;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use tower::limit::ConcurrencyLimitLayer;
use unfs::{
    Applied, CheckError, CheckReport, ConfigIssue, DiagnosticsReport, Engine, EngineConfig,
    EngineError, EngineStatus, Secret,
};

const MAX_BODY: usize = 256 * 1024;
const MAX_CONCURRENT_CHECKS: usize = 8;

pub fn router(engine: Engine, token: Secret) -> Router {
    let checks = Router::new()
        .route("/diagnostics/check", post(check))
        .layer(ConcurrencyLimitLayer::new(MAX_CONCURRENT_CHECKS));
    let v1 = Router::new()
        .route("/status", get(status))
        .route("/config", get(config).post(apply_config))
        .route("/diagnostics", get(diagnostics))
        .merge(checks)
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(
            Arc::new(token),
            require_token,
        ))
        .with_state(engine);
    Router::new()
        .route("/health", get(health))
        .nest("/api/v1", v1)
        .fallback(not_found)
        .layer(middleware::from_fn(require_loopback_host))
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    issues: Vec<ConfigIssue>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl ToString) -> Self {
        Self {
            status,
            code,
            message: message.to_string(),
            issues: Vec::new(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut error = json!({ "code": self.code, "message": self.message });
        if !self.issues.is_empty() {
            error["issues"] = json!(self.issues);
        }
        (self.status, Json(json!({ "error": error }))).into_response()
    }
}

impl From<EngineError> for ApiError {
    fn from(error: EngineError) -> Self {
        let status = match &error {
            EngineError::Config(_) => StatusCode::UNPROCESSABLE_ENTITY,
            EngineError::NotRunning
            | EngineError::Superseded
            | EngineError::Blocked(_)
            | EngineError::AlreadyStarted => StatusCode::SERVICE_UNAVAILABLE,
            EngineError::Routing(_) => StatusCode::FORBIDDEN,
            EngineError::Dns(_) | EngineError::AllRoutesFailed(_) | EngineError::Tls(_) => {
                StatusCode::BAD_GATEWAY
            }
        };
        let mut result = Self::new(status, error.code(), &error);
        if let EngineError::Config(config) = error {
            result.issues = config.issues;
        }
        result
    }
}

impl From<CheckError> for ApiError {
    fn from(error: CheckError) -> Self {
        let status = match error {
            CheckError::Engine(error) => return error.into(),
            CheckError::InvalidUrl => StatusCode::UNPROCESSABLE_ENTITY,
            CheckError::Timeout => StatusCode::GATEWAY_TIMEOUT,
            CheckError::Http(_) => StatusCode::BAD_GATEWAY,
        };
        Self::new(status, error.code(), &error)
    }
}

async fn require_loopback_host(request: Request, next: Next) -> Result<Response, ApiError> {
    let allowed = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<Authority>().ok())
        .is_some_and(|authority| {
            let host = authority.host().trim_matches(['[', ']']);
            host.eq_ignore_ascii_case("localhost")
                || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        });
    if !allowed {
        return Err(ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            "invalid_host",
            "the Host header must name a loopback address",
        ));
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn require_token(State(token): State<Arc<Secret>>, request: Request, next: Next) -> Response {
    let authorized = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|given| bool::from(given.ct_eq(token.expose().as_bytes())));
    if authorized {
        return next.run(request).await;
    }
    let mut response = ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "a valid bearer token is required",
    )
    .into_response();
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, "invalid_json", error))
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
}

/// Unauthenticated, so it reveals nothing beyond the process being alive.
async fn health() -> Json<Health> {
    Json(Health { status: "ok" })
}

async fn status(State(engine): State<Engine>) -> Json<EngineStatus> {
    Json(engine.status())
}

async fn config(State(engine): State<Engine>) -> Json<EngineConfig> {
    Json(engine.config())
}

async fn diagnostics(State(engine): State<Engine>) -> Json<DiagnosticsReport> {
    Json(engine.diagnostics())
}

/// Replaces the engine configuration until the daemon exits.
async fn apply_config(
    State(engine): State<Engine>,
    body: Bytes,
) -> Result<Json<Applied>, ApiError> {
    Ok(Json(engine.apply_config(parse(&body)?)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckRequest {
    url: String,
}

async fn check(State(engine): State<Engine>, body: Bytes) -> Result<Json<CheckReport>, ApiError> {
    let request: CheckRequest = parse(&body)?;
    Ok(Json(engine.check(&request.url).await?))
}

async fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such endpoint")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn app() -> (Router, Engine) {
        let engine = Engine::new(EngineConfig::default()).unwrap();
        engine.start().unwrap();
        (router(engine.clone(), Secret::new(TOKEN)), engine)
    }

    async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    fn request(method: &str, path: &str, body: impl Into<Body>) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "127.0.0.1:7878")
            .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(body.into())
            .unwrap()
    }

    #[tokio::test]
    async fn health_is_open_and_everything_else_needs_the_token() {
        let (app, _engine) = app();
        for (path, authorization, expected) in [
            ("/health", None, StatusCode::OK),
            ("/api/v1/status", None, StatusCode::UNAUTHORIZED),
            (
                "/api/v1/config",
                Some("Bearer wrong"),
                StatusCode::UNAUTHORIZED,
            ),
            ("/api/v1/diagnostics", Some(TOKEN), StatusCode::UNAUTHORIZED),
            ("/api/v1/unknown", None, StatusCode::UNAUTHORIZED),
        ] {
            let mut request = request("GET", path, "");
            request.headers_mut().remove(AUTHORIZATION);
            if let Some(value) = authorization {
                request
                    .headers_mut()
                    .insert(AUTHORIZATION, value.parse().unwrap());
            }
            assert_eq!(send(&app, request).await.0, expected, "{path}");
        }
        let mut post = request("POST", "/api/v1/config", "{}");
        post.headers_mut().remove(AUTHORIZATION);
        assert_eq!(send(&app, post).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn requests_for_other_hosts_are_refused() {
        let (app, _engine) = app();
        for (host, ok) in [
            ("localhost:7878", true),
            ("[::1]:7878", true),
            ("evil.example", false),
            ("127.0.0.1.evil.example", false),
            ("192.0.2.1", false),
        ] {
            let mut request = request("GET", "/health", "");
            request.headers_mut().insert(HOST, host.parse().unwrap());
            assert_eq!(send(&app, request).await.0.is_success(), ok, "{host}");
        }
    }

    #[tokio::test]
    async fn reports_status_config_and_diagnostics() {
        let (app, _engine) = app();
        let (status, body) = send(&app, request("GET", "/api/v1/status", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["state"], "running");
        let (_, body) = send(&app, request("GET", "/api/v1/config", "")).await;
        assert_eq!(body["routing"]["default"], json!(["direct"]));
        let (_, body) = send(&app, request("GET", "/api/v1/diagnostics", "")).await;
        assert_eq!(body["resolvers"][0]["name"], "system");
        let (status, _) = send(&app, request("GET", "/api/v1/unknown", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn configuration_can_be_replaced() {
        let (app, engine) = app();
        let body = r#"{"timeouts": {"connect_ms": 1234}}"#;
        let (status, body) = send(&app, request("POST", "/api/v1/config", body)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["generation"], 2);
        assert_eq!(engine.config().timeouts.connect_ms, 1234);
    }

    #[tokio::test]
    async fn invalid_configuration_is_explained_and_changes_nothing() {
        let (app, engine) = app();
        let before = engine.config();
        let oversized = format!("\"{}\"", "x".repeat(MAX_BODY));
        for (body, expected) in [
            ("not json", StatusCode::BAD_REQUEST),
            (r#"{"unknown": 1}"#, StatusCode::BAD_REQUEST),
            (
                r#"{"routing": {"default": ["proxy:x"]}}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (&oversized, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let request = request("POST", "/api/v1/config", body.to_owned());
            assert_eq!(send(&app, request).await.0, expected);
        }
        let body = r#"{"routing": {"default": ["proxy:x"]}}"#;
        let (_, body) = send(&app, request("POST", "/api/v1/config", body)).await;
        assert_eq!(body["error"]["issues"][0]["path"], "routing.default");
        assert_eq!(engine.config(), before);
    }

    #[tokio::test]
    async fn checks_make_a_real_request() {
        let (app, _engine) = app();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            assert!(stream.read(&mut [0; 1024]).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });
        let check = |url: String| {
            let body = json!({ "url": url }).to_string();
            request("POST", "/api/v1/diagnostics/check", body)
        };
        let (status, body) = send(&app, check(format!("http://127.0.0.1:{port}/"))).await;
        assert_eq!(
            (status, &body["http_status"]),
            (StatusCode::OK, &json!(204))
        );

        let (status, body) = send(&app, check(format!("http://127.0.0.1:{port}/"))).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body["error"]["code"], "connection_refused");

        let (status, _) = send(&app, check("file:///etc/passwd".into())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
}
