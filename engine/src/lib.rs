//! UNFS: a modular networking engine for applications.
//!
//! Build an [`Engine`] from an [`EngineConfig`], start it, and open
//! connections through it. The engine decides how each connection leaves the
//! machine (directly, through a proxy, or through a tunnel) and resolves names
//! with the configured DNS servers.
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use unfs::{Engine, EngineConfig, Target};
//!
//! let engine = Engine::new(EngineConfig::default())?;
//! engine.start()?;
//! let connection = engine.connect(&Target::new("example.com", 443)?).await?;
//! println!("connected via {}", connection.route.outbound);
//! engine.shutdown().await;
//! # Ok(())
//! # }
//! ```

mod check;
pub mod config;
pub mod diagnostics;
pub mod dns;
mod engine;
mod local_proxy;
pub mod proxy;
pub mod routing;
mod secret;
mod target;
pub mod transport;
pub mod tunnel;

pub use check::{CheckError, CheckReport, CheckTimings, HttpResponse};
pub use config::{ConfigError, ConfigIssue, EngineConfig};
pub use engine::{
    Applied, Attempt, Connection, DiagnosticsReport, Engine, EngineError, EngineState,
    EngineStatus, HttpForwarding, RouteInfo,
};
pub use local_proxy::{LocalProxy, LocalProxyAuth};
pub use secret::{EnvSecretStore, Secret, SecretError, SecretRef, SecretStore};
pub use target::{Host, Target, TargetError};
