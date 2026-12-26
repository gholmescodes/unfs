//! `unfs`: runs the engine with its management API, or uses it directly from
//! the command line.

mod api;

use std::io::IsTerminal;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use unfs::{Engine, EngineConfig, Host, Secret};

const TOKEN_VARIABLE: &str = "UNFS_API_TOKEN";
const MIN_TOKEN_LENGTH: usize = 32;
/// The DNS library is silenced because its messages contain queried names.
const DEFAULT_LOG_FILTER: &str =
    "warn,unfs=info,hickory_resolver=off,hickory_net=off,hickory_proto=off";

#[derive(Debug, Parser)]
#[command(name = "unfs", version, about = "Unified Network Foundation System")]
struct Cli {
    /// TOML configuration file. Built-in defaults are used without one.
    #[arg(long, short, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the engine and its management API until interrupted.
    Run,
    /// Check the configuration and print it with defaults filled in.
    Validate,
    /// Resolve a name with the configured DNS resolvers.
    Resolve { name: String },
    /// Request an http:// or https:// URL over the configured route.
    Check { url: String },
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DaemonConfig {
    api: ApiConfig,
    engine: EngineConfig,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ApiConfig {
    /// Must be a loopback address: the API is not encrypted.
    listen: SocketAddr,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: (Ipv4Addr::LOCALHOST, 7878).into(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let filter =
        EnvFilter::try_from_env("UNFS_LOG").unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let config = load_config(cli.config.as_deref())?;
    ensure!(
        config.api.listen.ip().is_loopback(),
        "api.listen must be a loopback address such as 127.0.0.1"
    );
    // Also validates the engine configuration, for every command.
    let engine = Engine::new(config.engine.clone())?;
    match cli.command {
        Command::Run => run(engine, config.api.listen).await,
        Command::Validate => {
            println!("{}", toml::to_string_pretty(&config)?);
            Ok(())
        }
        Command::Resolve { name } => {
            engine.start()?;
            print_json(&engine.resolve(&Host::parse(&name)?).await?)
        }
        Command::Check { url } => {
            engine.start()?;
            print_json(&engine.check(&url).await?)
        }
    }
}

fn load_config(path: Option<&Path>) -> Result<DaemonConfig> {
    let Some(path) = path else {
        return Ok(DaemonConfig::default());
    };
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))
}

fn print_json(value: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

async fn run(engine: Engine, listen: SocketAddr) -> Result<()> {
    let token = api_token()?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot listen on {listen}"))?;
    engine.start()?;
    tracing::info!(address = %listener.local_addr()?, "management API listening");
    axum::serve(listener, api::router(engine.clone(), token))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    engine.shutdown().await;
    Ok(())
}

/// Takes the API token from the environment, where the launching application
/// puts it. For interactive use one is generated and shown once; it is never
/// written to disk or to the log.
fn api_token() -> Result<Secret> {
    if let Ok(token) = std::env::var(TOKEN_VARIABLE) {
        ensure!(
            token.len() >= MIN_TOKEN_LENGTH && token.bytes().all(|b| b.is_ascii_graphic()),
            "{TOKEN_VARIABLE} must be at least {MIN_TOKEN_LENGTH} printable ASCII characters"
        );
        return Ok(Secret::new(token));
    }
    if !std::io::stdout().is_terminal() {
        bail!("set {TOKEN_VARIABLE} to a random value of at least {MIN_TOKEN_LENGTH} characters");
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no secure randomness: {e}"))?;
    let token: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    println!("Management API token for this run: {token}");
    Ok(Secret::new(token))
}

async fn shutdown_signal() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}
