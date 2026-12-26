//! Test results, and their JSON and Markdown forms.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::diagnose::Diagnosis;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    DnsResolution,
    TlsConnectivity,
    HttpProxy,
    Socks5Proxy,
    Timeouts,
    InterruptionRecovery,
    DnsFailureDetection,
    Latency,
    ErrorReporting,
    LeakDetection,
    /// A URL from a profile, tested in a real environment.
    Environment,
}

impl Category {
    pub fn title(self) -> &'static str {
        match self {
            Self::DnsResolution => "DNS resolution behavior",
            Self::TlsConnectivity => "HTTPS and TLS connectivity",
            Self::HttpProxy => "HTTP proxy compatibility",
            Self::Socks5Proxy => "SOCKS5 proxy compatibility",
            Self::Timeouts => "Connection timeout handling",
            Self::InterruptionRecovery => "Network interruption recovery",
            Self::DnsFailureDetection => "DNS failure detection",
            Self::Latency => "Latency measurements",
            Self::ErrorReporting => "Connection error reporting",
            Self::LeakDetection => "Traffic leak detection",
            Self::Environment => "Environment",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestResult {
    pub category: Category,
    pub name: String,
    pub expected: String,
    pub actual: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnosis: Option<Diagnosis>,
    /// Test-specific supporting data.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub diagnostics: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Simulated,
    Live,
    Comparison,
}

impl Kind {
    /// What a reader may conclude. Part of every report, so that results are
    /// not quoted as more than they are.
    fn scope(self) -> &'static str {
        match self {
            Self::Simulated => {
                "Simulated: every filter was a local mock. These results show how UNFS handles \
                 kinds of filtering. They are not evidence of compatibility with GoGuardian or \
                 any other product."
            }
            Self::Live => {
                "Live: these results describe one environment at one time. They do not establish \
                 general compatibility with any filtering product."
            }
            Self::Comparison => {
                "Comparison of live reports. Conclusions are inferences, and depend on the runs \
                 having used the same profile at about the same time."
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Environment {
    pub profile: String,
    pub label: String,
    /// Who gave permission to test here.
    pub authorized_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub kind: Kind,
    pub scope: String,
    pub unfs_version: String,
    pub platform: String,
    pub generated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<Environment>,
    pub passed: usize,
    pub failed: usize,
    pub results: Vec<TestResult>,
}

impl Report {
    pub fn new(kind: Kind, environment: Option<Environment>, results: Vec<TestResult>) -> Self {
        let passed = results.iter().filter(|result| result.passed).count();
        Self {
            kind,
            scope: kind.scope().into(),
            unfs_version: env!("CARGO_PKG_VERSION").into(),
            platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
            generated_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
            environment,
            passed,
            failed: results.len() - passed,
            results,
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("{} is not a compatibility report", path.display()))
    }

    /// Writes `<name>.json` and `<name>.md`.
    pub fn save(&self, directory: &Path, name: &str) -> Result<()> {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("cannot create {}", directory.display()))?;
        for (extension, text) in [
            ("json", serde_json::to_string_pretty(self)?),
            ("md", self.to_markdown()),
        ] {
            let path = directory.join(format!("{name}.{extension}"));
            std::fs::write(&path, text)
                .with_context(|| format!("cannot write {}", path.display()))?;
            println!("Wrote {}", path.display());
        }
        Ok(())
    }

    pub fn to_markdown(&self) -> String {
        let mut out = String::from("# UNFS filtering compatibility report\n\n");
        // Writing to a String cannot fail.
        let _ = writeln!(out, "> {}\n", self.scope);
        let _ = writeln!(
            out,
            "- Result: {} passed, {} failed\n- UNFS {} on {}\n- Generated at Unix time {}",
            self.passed, self.failed, self.unfs_version, self.platform, self.generated_at_unix
        );
        if let Some(environment) = &self.environment {
            let _ = writeln!(
                out,
                "- Profile: {}\n- Environment: {}\n- Authorized by: {}",
                inline(&environment.profile),
                inline(&environment.label),
                inline(&environment.authorized_by)
            );
        }
        out.push_str("\n| Result | Test | Category | Latency |\n|---|---|---|---|\n");
        for result in &self.results {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                verdict(result),
                inline(&result.name),
                result.category.title(),
                latency(result)
            );
        }
        for result in &self.results {
            let _ = writeln!(
                out,
                "\n## {}\n\n- Result: **{}**\n- Category: {}\n- Expected: {}\n- Actual: {}\n- Latency: {}",
                inline(&result.name),
                verdict(result),
                result.category.title(),
                inline(&result.expected),
                inline(&result.actual),
                latency(result)
            );
            if let Some(error) = &result.error {
                let _ = writeln!(out, "- Error: `{}`: {}", error.code, inline(&error.detail));
            }
            if let Some(diagnosis) = &result.diagnosis {
                let _ = writeln!(
                    out,
                    "- Likely origin: **{}** ({} confidence)",
                    diagnosis.origin.title(),
                    diagnosis.confidence.title()
                );
                for evidence in &diagnosis.evidence {
                    let _ = writeln!(out, "  - {}", inline(evidence));
                }
                let _ = writeln!(out, "- Next step: {}", inline(&diagnosis.next_step));
            }
            if !result.diagnostics.is_null() {
                let json = serde_json::to_string_pretty(&result.diagnostics).unwrap_or_default();
                // Text from servers must not be able to close the code block.
                let _ = writeln!(out, "\n```json\n{}\n```", json.replace("```", "'''"));
            }
        }
        out
    }
}

fn verdict(result: &TestResult) -> &'static str {
    if result.passed { "Success" } else { "Failure" }
}

fn latency(result: &TestResult) -> String {
    result
        .latency_ms
        .map_or_else(|| "n/a".into(), |ms| format!("{ms:.1} ms"))
}

/// Error text can come from remote servers, so keep it on one line and inert.
fn inline(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .replace('|', "\\|")
        .replace('<', "&lt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_cannot_alter_the_markdown() {
        let result = TestResult {
            category: Category::Environment,
            name: "a | b\n# heading".into(),
            expected: String::new(),
            actual: "<script>".into(),
            passed: false,
            latency_ms: None,
            error: None,
            url: None,
            diagnosis: None,
            diagnostics: serde_json::json!("```\n# x"),
        };
        let text = Report::new(Kind::Live, None, vec![result]).to_markdown();
        assert!(!text.contains("\n# heading") && !text.contains("<script>"));
        assert_eq!(text.matches("```").count(), 2);
        assert!(text.contains("do not establish"));
    }
}
