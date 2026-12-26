//! Recent events and basic measurements, held in memory only.
//!
//! Unless `record_targets` is enabled, names, addresses and detailed error
//! text are discarded on arrival, because together they form a browsing
//! history.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::Host;
use crate::config::DiagnosticsConfig;
use crate::dns::{DnsError, Resolution, Source, millis};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Latency {
    pub count: u64,
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
}

impl Latency {
    fn add(&mut self, ms: f64) {
        self.min_ms = if self.count == 0 {
            ms
        } else {
            self.min_ms.min(ms)
        };
        self.max_ms = self.max_ms.max(ms);
        self.count += 1;
        self.avg_ms += (ms - self.avg_ms) / self.count as f64;
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsEvent {
    pub at_unix_ms: u64,
    /// `ok`, or an error code.
    pub result: &'static str,
    pub duration_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addresses: Option<Vec<IpAddr>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionEvent {
    pub at_unix_ms: u64,
    pub outbound: String,
    pub protocol: &'static str,
    /// Time to a usable connection, including DNS and proxy handshakes.
    pub duration_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorEvent {
    pub at_unix_ms: u64,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Everything recorded, newest event first.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Snapshot {
    /// Lookups answered by a resolver; cached answers are not counted.
    pub dns_latency: Latency,
    pub connect_latency: Latency,
    pub dns_cache_hits: u64,
    pub error_count: u64,
    pub recent_dns: VecDeque<DnsEvent>,
    pub recent_connections: VecDeque<ConnectionEvent>,
    pub recent_errors: VecDeque<ErrorEvent>,
}

#[derive(Debug)]
struct State {
    config: DiagnosticsConfig,
    data: Snapshot,
}

#[derive(Debug)]
pub struct Recorder(Mutex<State>);

impl Recorder {
    pub fn new(config: DiagnosticsConfig) -> Self {
        Self(Mutex::new(State {
            config,
            data: Snapshot::default(),
        }))
    }

    /// Applies new settings. Turning off `record_targets` also erases what was
    /// recorded while it was on.
    pub fn configure(&self, config: DiagnosticsConfig) {
        let mut state = self.state();
        if state.config.record_targets && !config.record_targets {
            state.data = Snapshot::default();
        }
        state.data.recent_dns.truncate(config.history);
        state.data.recent_connections.truncate(config.history);
        state.data.recent_errors.truncate(config.history);
        state.config = config;
    }

    pub fn snapshot(&self) -> Snapshot {
        self.state().data.clone()
    }

    pub fn dns(&self, host: &Host, elapsed: Duration, result: &Result<Resolution, DnsError>) {
        let mut state = self.state();
        let State { config, data } = &mut *state;
        let mut event = DnsEvent {
            at_unix_ms: now(),
            result: "ok",
            duration_ms: millis(elapsed),
            source: None,
            resolver: None,
            name: config.record_targets.then(|| host.to_string()),
            addresses: None,
        };
        match result {
            Ok(resolution) => {
                match resolution.source {
                    // No lookup took place, so there is nothing to report.
                    Source::Literal | Source::Loopback => return,
                    Source::Cache => data.dns_cache_hits += 1,
                    Source::Resolver => data.dns_latency.add(event.duration_ms),
                }
                event.source = Some(resolution.source);
                event.resolver.clone_from(&resolution.resolver);
                event.addresses = config.record_targets.then(|| resolution.addresses.clone());
            }
            Err(error) => event.result = error.code(),
        }
        push(&mut data.recent_dns, event, config.history);
    }

    pub fn connection(
        &self,
        outbound: String,
        protocol: &'static str,
        elapsed: Duration,
        target: &dyn ToString,
    ) {
        let mut state = self.state();
        let State { config, data } = &mut *state;
        let event = ConnectionEvent {
            at_unix_ms: now(),
            outbound,
            protocol,
            duration_ms: millis(elapsed),
            target: config.record_targets.then(|| target.to_string()),
        };
        data.connect_latency.add(event.duration_ms);
        push(&mut data.recent_connections, event, config.history);
    }

    pub fn error(&self, code: &'static str, outbound: Option<String>, detail: &dyn ToString) {
        let mut state = self.state();
        let State { config, data } = &mut *state;
        data.error_count += 1;
        let event = ErrorEvent {
            at_unix_ms: now(),
            code,
            outbound,
            detail: config.record_targets.then(|| detail.to_string()),
        };
        push(&mut data.recent_errors, event, config.history);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn push<T>(events: &mut VecDeque<T>, event: T, limit: usize) {
    events.push_front(event);
    events.truncate(limit);
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recorder(record_targets: bool) -> Recorder {
        Recorder::new(DiagnosticsConfig {
            history: 2,
            record_targets,
        })
    }

    fn json(recorder: &Recorder) -> String {
        serde_json::to_string(&recorder.snapshot()).unwrap()
    }

    fn record(recorder: &Recorder) {
        let host = Host::parse("secret.example").unwrap();
        recorder.dns(&host, Duration::from_millis(5), &Err(DnsError::NotFound));
        recorder.connection("direct".into(), "tcp", Duration::from_millis(7), &host);
        recorder.error("timeout", None, &"secret.example timed out");
    }

    #[test]
    fn destinations_are_only_kept_on_request() {
        let private = recorder(false);
        record(&private);
        assert!(!json(&private).contains("secret.example"));

        let verbose = recorder(true);
        record(&verbose);
        assert_eq!(json(&verbose).matches("secret.example").count(), 3);
        verbose.configure(DiagnosticsConfig::default());
        assert!(!json(&verbose).contains("secret.example"));
    }

    #[test]
    fn history_is_bounded_but_totals_are_not() {
        let recorder = recorder(false);
        for _ in 0..5 {
            record(&recorder);
        }
        let snapshot = recorder.snapshot();
        assert_eq!(snapshot.recent_errors.len(), 2);
        assert_eq!(snapshot.error_count, 5);
        assert_eq!(snapshot.connect_latency.count, 5);
        assert_eq!(snapshot.connect_latency.avg_ms, 7.0);
    }
}
