//! Runs a profile in a real, authorized environment, and compares such runs.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use unfs::{Engine, EngineConfig};

use crate::diagnose::{BrowserResult, Origin, Signs, attribute, diagnose, observe};
use crate::report::{Category, Environment, Kind, Report, TestResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expectation {
    Reachable,
    Filtered,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub url: String,
    pub expect: Expectation,
    /// What happened when the URL was opened in the managed browser.
    #[serde(default)]
    pub browser: BrowserResult,
}

/// Describes an environment and what should happen in it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub description: String,
    /// Sites the filter is known to allow. If none of these work, the problem
    /// is connectivity and not filtering.
    pub controls: Vec<String>,
    #[serde(default)]
    pub sites: Vec<Site>,
    #[serde(default)]
    pub signs: Signs,
}

impl Profile {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let profile: Self =
            toml::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))?;
        ensure!(
            !profile.controls.is_empty(),
            "the profile needs at least one control site"
        );
        Ok(profile)
    }
}

/// The engine used for live runs. It takes the system's DNS and a direct route,
/// like an ordinary application, and offers no way to choose otherwise: tests of
/// a filter must not go around it.
pub fn engine(ca_files: Vec<PathBuf>) -> Result<Engine> {
    let mut config = EngineConfig::default();
    config.tls.extra_ca_files = ca_files;
    let engine = Engine::new(config)?;
    engine.start()?;
    Ok(engine)
}

pub async fn run(engine: &Engine, profile: &Profile, environment: Environment) -> Report {
    let mut controls = Vec::new();
    for url in &profile.controls {
        controls.push((url, observe(engine, url, &profile.signs).await));
    }
    let controls_work = controls.iter().any(|(_, seen)| seen.reached());

    let mut results = Vec::new();
    for (url, seen) in controls {
        let name = format!("Control: {url}");
        let site = Site {
            url: url.clone(),
            expect: Expectation::Reachable,
            browser: BrowserResult::NotTested,
        };
        results.push(result(name, &site, seen, profile, controls_work));
    }
    for site in &profile.sites {
        let seen = observe(engine, &site.url, &profile.signs).await;
        let name = format!("Site: {}", site.url);
        results.push(result(name, site, seen, profile, controls_work));
    }
    Report::new(Kind::Live, Some(environment), results)
}

fn result(
    name: String,
    site: &Site,
    seen: crate::diagnose::Observation,
    profile: &Profile,
    controls_work: bool,
) -> TestResult {
    let diagnosis = diagnose(&seen, &profile.signs, controls_work, site.browser);
    let reached = matches!(diagnosis.origin, Origin::None | Origin::BrowserRestriction);
    let passed = match site.expect {
        Expectation::Reachable => reached,
        // An outage or a broken certificate is not the filter doing its job.
        Expectation::Filtered => {
            matches!(
                diagnosis.origin,
                Origin::DnsResolution | Origin::DeviceFiltering | Origin::NetworkFiltering
            ) || seen.matched_sign.is_some()
        }
    };
    let actual = match (&seen.error, seen.http_status) {
        (Some(error), _) => format!("Failed with {}", error.code),
        (None, Some(status)) if seen.matched_sign.is_some() => {
            format!("Filter response (HTTP {status})")
        }
        (None, status) => format!("Reached (HTTP {})", status.unwrap_or_default()),
    };
    TestResult {
        category: Category::Environment,
        name,
        expected: match site.expect {
            Expectation::Reachable => "Reachable through UNFS".into(),
            Expectation::Filtered => "Filtered, with recognisable evidence".into(),
        },
        actual,
        passed,
        latency_ms: seen.total_ms.or(seen.dns_ms),
        error: seen.error.clone(),
        url: Some(site.url.clone()),
        diagnosis: Some(diagnosis),
        diagnostics: serde_json::to_value(&seen).unwrap_or_default(),
    }
}

/// Attributes each failure on a managed device by comparing it with runs of the
/// same profile elsewhere.
pub fn compare(managed: &Report, same: &Report, other: Option<&Report>) -> Result<Report> {
    for report in [Some(managed), Some(same), other].into_iter().flatten() {
        if report.kind != Kind::Live {
            bail!("only reports from live runs can be compared");
        }
    }
    let find = |report: &Report, url: &str| {
        report
            .results
            .iter()
            .find(|result| result.url.as_deref() == Some(url))
            .and_then(|result| result.diagnosis.clone())
    };
    let mut results = Vec::new();
    for result in &managed.results {
        let (Some(url), Some(diagnosis)) = (&result.url, &result.diagnosis) else {
            continue;
        };
        let Some(same) = find(same, url) else {
            continue;
        };
        let other = other.and_then(|report| find(report, url));
        let conclusion = attribute(diagnosis, &same, other.as_ref());
        results.push(TestResult {
            name: url.clone(),
            expected: "A failure can be attributed".into(),
            actual: format!("Origin: {}", conclusion.origin.title()),
            passed: conclusion.origin != Origin::Undetermined,
            diagnosis: Some(conclusion),
            diagnostics: serde_json::Value::Null,
            ..result.clone()
        });
    }
    ensure!(!results.is_empty(), "the reports have no sites in common");
    Ok(Report::new(
        Kind::Comparison,
        managed.environment.clone(),
        results,
    ))
}
