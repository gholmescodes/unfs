//! Repeatable scenarios covering each kind of filtering, run against the mocks.

use std::fmt::Write as _;
use std::future::Future;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use unfs::{CheckError, Engine, Host, Target};

use crate::diagnose::{
    BrowserResult, Diagnosis, Observation, Origin, Sign, Signs, diagnose, observe,
};
use crate::mock::{Authority, BLOCK_PAGE_HOST, BLOCK_PAGE_TEXT, Behavior, Dns, Proxy, Web};
use crate::report::{Category, ErrorDetail, TestResult};

/// No scenario should come near this; it stops a fault from hanging the suite.
const LIMIT: Duration = Duration::from_secs(20);

struct Outcome {
    passed: bool,
    actual: String,
    latency_ms: Option<f64>,
    error: Option<ErrorDetail>,
    diagnosis: Option<Diagnosis>,
    diagnostics: Value,
}

impl Outcome {
    fn new(passed: bool, actual: impl Into<String>, diagnostics: Value) -> Self {
        Self {
            passed,
            actual: actual.into(),
            latency_ms: None,
            error: None,
            diagnosis: None,
            diagnostics,
        }
    }

    fn latency(mut self, ms: Option<f64>) -> Self {
        self.latency_ms = ms;
        self
    }

    fn error(mut self, code: &str, detail: impl ToString) -> Self {
        self.error = Some(ErrorDetail {
            code: code.into(),
            detail: detail.to_string(),
        });
        self
    }
}

struct Scenario {
    category: Category,
    name: &'static str,
    expected: &'static str,
    run: fn() -> BoxFuture<'static, Result<Outcome>>,
}

macro_rules! scenarios {
    ($($category:ident $name:literal $expected:literal $run:ident;)*) => {
        &[$(Scenario {
            category: Category::$category,
            name: $name,
            expected: $expected,
            run: || Box::pin($run()),
        }),*]
    };
}

const SCENARIOS: &[Scenario] = scenarios! {
    DnsResolution "Allowed name resolves and is cached"
        "First answer comes from the resolver, the second from the cache" dns_allowed;
    DnsResolution "Name blocked with a non-existence answer"
        "Fails with dns_not_found; origin: DNS resolution" dns_blocked;
    DnsResolution "Name blocked with a sinkhole address"
        "Origin: DNS resolution" dns_sinkhole;
    TlsConnectivity "Trusted HTTPS site"
        "HTTP 200 over verified TLS" tls_trusted;
    TlsConnectivity "TLS inspection by an unknown authority"
        "Rejected before any request is sent; origin: TLS connection failure" tls_inspected;
    TlsConnectivity "TLS inspection with the authority installed"
        "HTTP 200 once the administrator's CA file is configured" tls_inspection_trusted;
    TlsConnectivity "Block page certificate for another name"
        "Rejected; recognised as network-level filtering" tls_block_certificate;
    HttpProxy "Filtering HTTP proxy allows a site"
        "HTTP 200 through the proxy, with no local DNS query" http_proxy_allows;
    HttpProxy "Filtering HTTP proxy refuses a site"
        "Fails with proxy_target_unreachable and is not retried directly" http_proxy_refuses;
    Socks5Proxy "Filtering SOCKS5 proxy allows a site"
        "HTTP 200 through the proxy, with no local DNS query" socks5_proxy_allows;
    Socks5Proxy "Filtering SOCKS5 proxy refuses a site"
        "Fails with proxy_target_unreachable and is not retried directly" socks5_proxy_refuses;
    Timeouts "Server accepts but never responds"
        "Fails with timeout close to the 300 ms limit" stalled_server;
    Timeouts "Proxy accepts but never responds"
        "Fails with proxy_timeout close to the 300 ms limit" stalled_proxy;
    InterruptionRecovery "Connections are reset, then restored"
        "Fails while interrupted, then works without restarting the engine" recovers_from_reset;
    InterruptionRecovery "DNS outage ends"
        "Fails with dns_failed during the outage, then works without a restart" recovers_from_dns_outage;
    InterruptionRecovery "Response cut off partway"
        "Reported as http_failed, not as a complete response" response_cut_short;
    DnsFailureDetection "Resolver returns an error"
        "Fails with dns_failed; origin: DNS resolution" dns_server_error;
    DnsFailureDetection "Resolver does not answer"
        "Fails with dns_failed close to the 300 ms limit" dns_silent;
    DnsFailureDetection "Failing resolver is replaced"
        "The second resolver answers and the first is marked as failing" dns_failover;
    Latency "Response delay is measured"
        "A 150 ms server delay is reported as 150 to 650 ms" measures_latency;
    ErrorReporting "Refused, reset and redirected connections"
        "Each is reported with its own code or diagnosis" distinguishes_errors;
    ErrorReporting "Block page shown in place of a site"
        "Recognised as filtering even though the status is 200" recognises_block_page;
    ErrorReporting "Everything fails at once"
        "Origin: ordinary network connectivity, not filtering" recognises_outage;
    ErrorReporting "Diagnostics keep destinations private"
        "Errors are recorded without the site's name" diagnostics_are_private;
    LeakDetection "Required tunnel is down"
        "TCP, QUIC and DNS all blocked; canary servers see nothing" tunnel_down;
    LeakDetection "Tunnel becomes required while connected"
        "The connection opened outside the tunnel is closed" tunnel_required_midway;
};

/// Runs every scenario, one at a time so that they cannot affect each other's
/// timing.
pub async fn run_all() -> Vec<TestResult> {
    let mut results = Vec::new();
    for scenario in SCENARIOS {
        let outcome = match timeout(LIMIT, (scenario.run)()).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => Outcome::new(false, "The test could not complete", Value::Null)
                .error("test_error", format!("{error:#}")),
            Err(_) => Outcome::new(false, "The test did not finish", Value::Null)
                .error("test_timeout", format!("exceeded {LIMIT:?}")),
        };
        results.push(TestResult {
            category: scenario.category,
            name: scenario.name.into(),
            expected: scenario.expected.into(),
            actual: outcome.actual,
            passed: outcome.passed,
            latency_ms: outcome.latency_ms,
            error: outcome.error,
            url: None,
            diagnosis: outcome.diagnosis,
            diagnostics: outcome.diagnostics,
        });
    }
    results
}

/// Configuration for an engine that uses the mock resolver.
fn config(dns: &Dns, extra: &str) -> String {
    let mut text = String::from(extra);
    let _ = write!(
        text,
        "\n[[dns.resolvers]]\nname='mock'\nprotocol='udp'\naddress='127.0.0.1'\nport={}\n",
        dns.port
    );
    text
}

fn start(config: &str) -> Result<Engine> {
    let engine = Engine::new(toml::from_str(config)?)?;
    engine.start()?;
    Ok(engine)
}

fn signs() -> Signs {
    let sign = |contains: &str, indicates| Sign {
        contains: contains.into(),
        indicates,
    };
    Signs {
        certificate: vec![sign("mock-dns-filter.test", Origin::NetworkFiltering)],
        redirect_host: vec![sign(BLOCK_PAGE_HOST, Origin::Undetermined)],
        body: vec![sign(BLOCK_PAGE_TEXT, Origin::Undetermined)],
        sinkholes: vec![[0, 0, 0, 0].into()],
    }
}

async fn investigate(engine: &Engine, url: &str) -> (Observation, Diagnosis) {
    let seen = observe(engine, url, &signs()).await;
    let diagnosis = diagnose(&seen, &signs(), true, BrowserResult::NotTested);
    (seen, diagnosis)
}

/// Observes a URL and expects a particular diagnosis, and error code if given.
async fn expect_origin(
    engine: &Engine,
    url: &str,
    origin: Origin,
    code: Option<&str>,
) -> Result<Outcome> {
    let (seen, diagnosis) = investigate(engine, url).await;
    let seen_code = seen.error.as_ref().map(|error| error.code.as_str());
    let actual = format!(
        "{}; origin: {}",
        match seen_code {
            Some(code) => format!("Failed with {code}"),
            None => format!("HTTP {}", seen.http_status.unwrap_or_default()),
        },
        diagnosis.origin.title()
    );
    let mut outcome = Outcome::new(
        diagnosis.origin == origin && seen_code == code,
        actual,
        serde_json::to_value(&seen)?,
    )
    .latency(seen.total_ms.or(seen.dns_ms));
    outcome.error = seen.error;
    outcome.diagnosis = Some(diagnosis);
    Ok(outcome)
}

async fn expect_reached(engine: &Engine, url: &str) -> Result<Outcome> {
    expect_origin(engine, url, Origin::None, None).await
}

fn failure<T>(result: Result<T, CheckError>) -> Result<CheckError> {
    match result {
        Ok(_) => bail!("the request succeeded, but should have failed"),
        Err(error) => Ok(error),
    }
}

async fn timed<T>(work: impl Future<Output = T>) -> (T, f64) {
    let started = Instant::now();
    let result = work.await;
    (result, started.elapsed().as_secs_f64() * 1000.0)
}

/// A 300 ms limit should take effect promptly, but not early. The upper bound
/// leaves room for a busy machine.
fn near_limit(ms: f64) -> bool {
    (295.0..2_000.0).contains(&ms)
}

async fn dns_allowed() -> Result<Outcome> {
    let dns = Dns::start().await?;
    let engine = start(&config(&dns, ""))?;
    let host = Host::parse("allowed.test")?;
    let first = engine.resolve(&host).await?;
    let queries = dns.queries.get();
    let second = engine.resolve(&host).await?;
    let cached = dns.queries.get() == queries;
    Ok(Outcome::new(
        first.source == unfs::dns::Source::Resolver
            && second.source == unfs::dns::Source::Cache
            && first.addresses == second.addresses
            && cached,
        format!(
            "First from {:?}, second from {:?}",
            first.source, second.source
        ),
        json!({ "first": first, "second": second }),
    )
    .latency(Some(first.duration_ms)))
}

async fn dns_blocked() -> Result<Outcome> {
    let engine = start(&config(&Dns::start().await?, ""))?;
    let code = Some("dns_not_found");
    expect_origin(&engine, "http://blocked.test/", Origin::DnsResolution, code).await
}

async fn dns_sinkhole() -> Result<Outcome> {
    let engine = start(&config(&Dns::start().await?, "timeouts.check_ms = 1000"))?;
    // Port 1 is closed, so whatever 0.0.0.0 means here, nothing answers.
    let (seen, diagnosis) = investigate(&engine, "http://sinkhole.test:1/").await;
    let mut outcome = Outcome::new(
        diagnosis.origin == Origin::DnsResolution,
        format!(
            "Resolved to {:?}; origin: {}",
            seen.addresses,
            diagnosis.origin.title()
        ),
        serde_json::to_value(&seen)?,
    )
    .latency(seen.dns_ms);
    outcome.error = seen.error;
    outcome.diagnosis = Some(diagnosis);
    Ok(outcome)
}

fn trusting(authority: &Authority) -> String {
    format!(
        "tls.extra_ca_files = ['{}']",
        authority.pem_path().display()
    )
}

async fn tls_trusted() -> Result<Outcome> {
    let authority = Authority::new("Mock Public CA")?;
    let web = Web::start(Behavior::Serve, Some(authority.server("site.test")?)).await?;
    let engine = start(&config(&Dns::start().await?, &trusting(&authority)))?;
    expect_reached(
        &engine,
        &format!("https://site.test:{}/", web.address.port()),
    )
    .await
}

async fn tls_inspected() -> Result<Outcome> {
    let inspector = Authority::new("Mock Inspection CA")?;
    let web = Web::start(Behavior::Serve, Some(inspector.server("site.test")?)).await?;
    let engine = start(&config(&Dns::start().await?, ""))?;
    let url = format!("https://site.test:{}/", web.address.port());
    let mut outcome = expect_origin(&engine, &url, Origin::TlsFailure, Some("tls_failed")).await?;
    let issuer = outcome.diagnostics["certificate"]["issuer"].to_string();
    let requests = web.requests.get();
    outcome.passed &= requests == 0 && issuer.contains("Mock Inspection CA");
    let _ = write!(
        outcome.actual,
        "; the inspector received {requests} requests; issuer reported as {issuer}"
    );
    Ok(outcome)
}

async fn tls_inspection_trusted() -> Result<Outcome> {
    let inspector = Authority::new("Mock Inspection CA")?;
    let web = Web::start(Behavior::Serve, Some(inspector.server("site.test")?)).await?;
    let engine = start(&config(&Dns::start().await?, &trusting(&inspector)))?;
    expect_reached(
        &engine,
        &format!("https://site.test:{}/", web.address.port()),
    )
    .await
}

async fn tls_block_certificate() -> Result<Outcome> {
    let filter = Authority::new("Mock Filter CA")?;
    let acceptor = filter.server("mock-dns-filter.test")?;
    let web = Web::start(Behavior::ShowBlockPage, Some(acceptor)).await?;
    let engine = start(&config(&Dns::start().await?, ""))?;
    let url = format!("https://site.test:{}/", web.address.port());
    expect_origin(&engine, &url, Origin::NetworkFiltering, Some("tls_failed")).await
}

fn proxied(proxy: &Proxy, protocol: &str) -> String {
    format!(
        "routing.default = ['proxy:filter']\n[[proxies]]\nname='filter'\nprotocol='{protocol}'\nhost='127.0.0.1'\nport={}\n",
        proxy.address.port()
    )
}

async fn proxy_allows(proxy: Proxy, protocol: &str, authority: &Authority) -> Result<Outcome> {
    let dns = Dns::start().await?;
    let settings = format!("{}\n{}", trusting(authority), proxied(&proxy, protocol));
    let engine = start(&config(&dns, &settings))?;
    let response = engine.get("https://site.test/").await?;
    let queries = dns.queries.get();
    Ok(Outcome::new(
        response.status == 200 && queries == 0,
        format!("HTTP {} with {queries} local DNS queries", response.status),
        json!({ "route": response.route, "timings": response.timings }),
    )
    .latency(Some(response.timings.total_ms)))
}

async fn proxy_refuses(proxy: Proxy, protocol: &str, direct: &Web) -> Result<Outcome> {
    let dns = Dns::start().await?;
    let engine = start(&config(&dns, &proxied(&proxy, protocol)))?;
    // The site is up and directly reachable, so a bypass would be noticed.
    let target = Target::new("blocked.test", direct.address.port())?;
    let (result, ms) = timed(engine.connect(&target)).await;
    let Err(error) = result else {
        bail!("connected in spite of the proxy's refusal");
    };
    let (refused, bypassed) = (proxy.refused.get(), direct.connections.get());
    Ok(Outcome::new(
        error.code() == "proxy_target_unreachable"
            && refused == 1
            && bypassed == 0
            && dns.queries.get() == 0,
        format!(
            "Failed with {}; {bypassed} direct connections",
            error.code()
        ),
        json!({ "refused_by_proxy": refused, "direct_connections": bypassed }),
    )
    .latency(Some(ms))
    .error(error.code(), &error))
}

async fn http_proxy_allows() -> Result<Outcome> {
    let authority = Authority::new("Mock Public CA")?;
    let web = Web::start(Behavior::Serve, Some(authority.server("site.test")?)).await?;
    proxy_allows(Proxy::http(web.address).await?, "http", &authority).await
}

async fn socks5_proxy_allows() -> Result<Outcome> {
    let authority = Authority::new("Mock Public CA")?;
    let web = Web::start(Behavior::Serve, Some(authority.server("site.test")?)).await?;
    proxy_allows(Proxy::socks5(web.address).await?, "socks5", &authority).await
}

async fn http_proxy_refuses() -> Result<Outcome> {
    let web = Web::start(Behavior::Serve, None).await?;
    proxy_refuses(Proxy::http(web.address).await?, "http", &web).await
}

async fn socks5_proxy_refuses() -> Result<Outcome> {
    let web = Web::start(Behavior::Serve, None).await?;
    proxy_refuses(Proxy::socks5(web.address).await?, "socks5", &web).await
}

async fn stalled_server() -> Result<Outcome> {
    let web = Web::start(Behavior::Stall, None).await?;
    let engine = start(&config(&Dns::start().await?, "timeouts.check_ms = 300"))?;
    let url = format!("http://site.test:{}/", web.address.port());
    let (result, ms) = timed(engine.get(&url)).await;
    let error = failure(result)?;
    Ok(Outcome::new(
        error.code() == "timeout" && near_limit(ms),
        format!("Failed with {} after {ms:.0} ms", error.code()),
        json!({ "limit_ms": 300 }),
    )
    .latency(Some(ms))
    .error(error.code(), &error))
}

async fn stalled_proxy() -> Result<Outcome> {
    let web = Web::start(Behavior::Stall, None).await?;
    let proxy = Proxy {
        address: web.address,
        refused: Default::default(),
    };
    let settings = format!("timeouts.handshake_ms = 300\n{}", proxied(&proxy, "http"));
    let engine = start(&config(&Dns::start().await?, &settings))?;
    let target = Target::new("site.test", 443)?;
    let (result, ms) = timed(engine.connect(&target)).await;
    let Err(error) = result else {
        bail!("connected through a proxy that never answered");
    };
    Ok(Outcome::new(
        error.code() == "proxy_timeout" && near_limit(ms),
        format!("Failed with {} after {ms:.0} ms", error.code()),
        json!({ "limit_ms": 300 }),
    )
    .latency(Some(ms))
    .error(error.code(), &error))
}

async fn recovers_from_reset() -> Result<Outcome> {
    let web = Web::start(Behavior::Serve, None).await?;
    let engine = start(&config(&Dns::start().await?, ""))?;
    let url = format!("http://site.test:{}/", web.address.port());
    let before = engine.get(&url).await?.status;
    web.behavior.set(Behavior::Reset);
    let error = failure(engine.get(&url).await)?;
    web.behavior.set(Behavior::Serve);
    let after = engine.get(&url).await?;
    Ok(Outcome::new(
        before == 200 && after.status == 200,
        format!(
            "HTTP {before}, then {} while interrupted, then HTTP {}",
            error.code(),
            after.status
        ),
        json!({ "outbounds": engine.diagnostics().outbounds }),
    )
    .latency(Some(after.timings.total_ms))
    .error(error.code(), &error))
}

async fn recovers_from_dns_outage() -> Result<Outcome> {
    let dns = Dns::start().await?;
    let settings = "timeouts.dns_ms = 300\ndns.cache_size = 0";
    let engine = start(&config(&dns, settings))?;
    let host = Host::parse("site.test")?;
    engine.resolve(&host).await?;
    dns.outage.set(true);
    let Err(error) = engine.resolve(&host).await else {
        bail!("resolved during the outage");
    };
    dns.outage.set(false);
    let after = engine.resolve(&host).await?;
    Ok(Outcome::new(
        error.code() == "dns_failed" && !after.addresses.is_empty(),
        format!(
            "Failed with {} during the outage, then resolved",
            error.code()
        ),
        json!({ "resolvers": engine.diagnostics().resolvers }),
    )
    .latency(Some(after.duration_ms))
    .error(error.code(), &error))
}

async fn response_cut_short() -> Result<Outcome> {
    let web = Web::start(Behavior::CutShort, None).await?;
    let engine = start(&config(&Dns::start().await?, ""))?;
    let url = format!("http://site.test:{}/", web.address.port());
    let (result, ms) = timed(engine.get(&url)).await;
    let error = failure(result)?;
    Ok(Outcome::new(
        error.code() == "http_failed",
        format!("Failed with {}", error.code()),
        Value::Null,
    )
    .latency(Some(ms))
    .error(error.code(), &error))
}

async fn dns_server_error() -> Result<Outcome> {
    let engine = start(&config(&Dns::start().await?, ""))?;
    let code = Some("dns_failed");
    expect_origin(&engine, "http://error.test/", Origin::DnsResolution, code).await
}

async fn dns_silent() -> Result<Outcome> {
    let engine = start(&config(&Dns::start().await?, "timeouts.dns_ms = 300"))?;
    let host = Host::parse("silent.test")?;
    let (result, ms) = timed(engine.resolve(&host)).await;
    let Err(error) = result else {
        bail!("resolved without an answer");
    };
    Ok(Outcome::new(
        error.code() == "dns_failed" && near_limit(ms),
        format!("Failed with {} after {ms:.0} ms", error.code()),
        json!({ "resolvers": engine.diagnostics().resolvers }),
    )
    .latency(Some(ms))
    .error(error.code(), &error))
}

async fn dns_failover() -> Result<Outcome> {
    let (broken, backup) = (Dns::start().await?, Dns::start().await?);
    broken.outage.set(true);
    let text = config(&broken, "timeouts.dns_ms = 300")
        + &config(&backup, "").replace("'mock'", "'backup'");
    let engine = start(&text)?;
    let found = engine.resolve(&Host::parse("site.test")?).await?;
    let resolvers = engine.diagnostics().resolvers;
    let answered_by = found.resolver.unwrap_or_default();
    Ok(Outcome::new(
        answered_by == "backup" && resolvers[0].failures == 1,
        format!(
            "Answered by {answered_by}; the first resolver recorded {} failure",
            resolvers[0].failures
        ),
        json!({ "resolvers": resolvers }),
    )
    .latency(Some(found.duration_ms)))
}

async fn measures_latency() -> Result<Outcome> {
    const DELAY: f64 = 150.0;
    let web = Web::start(Behavior::ServeAfter(Duration::from_millis(150)), None).await?;
    let engine = start(&config(&Dns::start().await?, ""))?;
    let url = format!("http://site.test:{}/", web.address.port());
    let timings = engine.get(&url).await?.timings;
    Ok(Outcome::new(
        // Timers may round down by a millisecond.
        (DELAY - 1.0..DELAY + 500.0).contains(&timings.response_ms)
            && timings.total_ms >= timings.connect_ms + timings.response_ms,
        format!("Response time measured as {:.0} ms", timings.response_ms),
        json!({ "timings": timings, "server_delay_ms": DELAY }),
    )
    .latency(Some(timings.total_ms)))
}

async fn distinguishes_errors() -> Result<Outcome> {
    let engine = start(&config(&Dns::start().await?, ""))?;
    let reset = Web::start(Behavior::Reset, None).await?;
    let redirected = Web::start(Behavior::RedirectToBlockPage, None).await?;
    let url = |port: u16| format!("http://site.test:{port}/");
    let (refused, _) = investigate(&engine, &url(1)).await;
    let (reset, _) = investigate(&engine, &url(reset.address.port())).await;
    let (redirected, _) = investigate(&engine, &url(redirected.address.port())).await;
    let code = |seen: &Observation| seen.error.as_ref().map(|error| error.code.clone());
    let (refused, reset) = (code(&refused), code(&reset));
    // Depending on timing, a reset arrives while connecting or afterwards.
    let reset_ok = matches!(reset.as_deref(), Some("http_failed" | "connect_failed"));
    Ok(Outcome::new(
        refused.as_deref() == Some("connection_refused")
            && reset_ok
            && redirected.redirect_host.as_deref() == Some(BLOCK_PAGE_HOST)
            && redirected.matched_sign.is_some(),
        format!(
            "Refused: {}; reset: {}; redirected to {}",
            refused.as_deref().unwrap_or("none"),
            reset.as_deref().unwrap_or("none"),
            redirected.redirect_host.as_deref().unwrap_or("nowhere")
        ),
        json!({ "refused": refused, "reset": reset, "redirected": redirected }),
    ))
}

async fn recognises_block_page() -> Result<Outcome> {
    let web = Web::start(Behavior::ShowBlockPage, None).await?;
    let engine = start(&config(&Dns::start().await?, ""))?;
    let url = format!("http://site.test:{}/", web.address.port());
    let mut outcome = expect_origin(&engine, &url, Origin::Undetermined, None).await?;
    outcome.passed &= !outcome.diagnostics["matched_sign"].is_null();
    outcome.actual += "; matched a known block page";
    Ok(outcome)
}

async fn recognises_outage() -> Result<Outcome> {
    let engine = start(&config(&Dns::start().await?, ""))?;
    let seen = observe(&engine, "http://site.test:1/", &signs()).await;
    let diagnosis = diagnose(&seen, &signs(), false, BrowserResult::NotTested);
    let mut outcome = Outcome::new(
        diagnosis.origin == Origin::Connectivity,
        format!("Origin: {}", diagnosis.origin.title()),
        serde_json::to_value(&seen)?,
    );
    outcome.error = seen.error;
    outcome.diagnosis = Some(diagnosis);
    Ok(outcome)
}

async fn diagnostics_are_private() -> Result<Outcome> {
    let engine = start(&config(&Dns::start().await?, ""))?;
    let _ = engine.get("http://private-site.test:1/").await;
    let _ = engine.get("http://blocked.private-site.test/").await;
    let report = engine.diagnostics();
    let errors = report.events.error_count;
    let text = serde_json::to_string(&report)?;
    let named = text.contains("private-site");
    Ok(Outcome::new(
        errors == 2 && !named,
        format!(
            "{errors} errors recorded; the site's name is {}",
            if named { "present" } else { "absent" }
        ),
        json!({ "recent_errors": report.events.recent_errors }),
    ))
}

async fn tunnel_down() -> Result<Outcome> {
    let dns = Dns::start().await?;
    let web = Web::start(Behavior::Serve, None).await?;
    let port = web.address.port();
    let url = format!("http://site.test:{port}/");
    // First show that the canaries notice traffic when nothing stops it.
    start(&config(&dns, ""))?.get(&url).await?;
    let (dns_before, web_before) = (dns.queries.get(), web.connections.get());
    ensure!(
        dns_before > 0 && web_before == 1,
        "the canaries do not detect traffic"
    );

    let engine = start(&config(&dns, "[tunnel]\ninterface = 'unfs-absent0'"))?;
    let by_name = Target::new("site.test", port)?;
    let by_address = Target::new("127.0.0.1", port)?;
    let mut codes = Vec::new();
    codes.push(failure(engine.get(&url).await)?.code());
    for target in [&by_name, &by_address] {
        let tcp = engine.connect(target).await.err().context("TCP leaked")?;
        let quic = engine
            .connect_quic(target, &[b"h3"])
            .await
            .err()
            .context("QUIC leaked")?;
        codes.extend([tcp.code(), quic.code()]);
    }
    let lookup = engine.resolve(by_name.host()).await;
    codes.push(lookup.err().context("DNS leaked")?.code());
    // Give a stray packet time to arrive.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let leaked_dns = dns.queries.get() - dns_before;
    let leaked_tcp = web.connections.get() - web_before;
    let blocked = codes.iter().all(|code| *code == "egress_blocked");
    Ok(Outcome::new(
        blocked && leaked_dns == 0 && leaked_tcp == 0,
        format!(
            "{} attempts blocked; canaries saw {leaked_dns} DNS queries and {leaked_tcp} connections",
            codes.len()
        ),
        json!({ "codes": codes, "status": engine.status() }),
    )
    .error("egress_blocked", "the required tunnel is down, as intended"))
}

async fn tunnel_required_midway() -> Result<Outcome> {
    let web = Web::start(Behavior::Echo, None).await?;
    let engine = start(&config(&Dns::start().await?, ""))?;
    let target = Target::new("site.test", web.address.port())?;
    let mut connection = engine.connect(&target).await?;
    connection.write_all(b"x").await?;
    ensure!(connection.read_u8().await? == b'x', "echo failed");

    let mut new = engine.config();
    new.tunnel = Some(toml::from_str("interface = 'unfs-absent0'")?);
    let applied = engine.apply_config(new)?;
    let closed = connection.write_all(b"y").await.is_err();
    Ok(Outcome::new(
        applied.connections_closed && closed,
        if closed {
            "The connection was closed"
        } else {
            "The connection stayed open outside the tunnel"
        },
        json!({ "status": engine.status() }),
    ))
}
