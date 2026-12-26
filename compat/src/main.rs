//! `unfs-compat`: the filtering compatibility suite's command line.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use unfs_compat::live::{self, Profile};
use unfs_compat::report::{Environment, Kind, Report};
use unfs_compat::scenarios;

#[derive(Debug, Parser)]
#[command(
    name = "unfs-compat",
    version,
    about = "UNFS filtering compatibility test suite"
)]
struct Cli {
    /// Where to write the reports.
    #[arg(long, global = true, default_value = "compat-reports")]
    out: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run every scenario against local mock filters.
    Simulate,
    /// Test the sites in a profile from this device, on this network.
    Live {
        #[arg(long)]
        profile: PathBuf,
        /// Name or role of the person who authorized testing here.
        #[arg(long)]
        authorized_by: String,
        /// Describes this device and network; also names the report.
        #[arg(long)]
        label: String,
        /// CA certificate (PEM) from the administrator, if TLS is inspected.
        #[arg(long)]
        ca_file: Vec<PathBuf>,
    },
    /// Attribute failures by comparing live reports.
    Compare {
        /// Report from the managed device.
        #[arg(long)]
        managed: PathBuf,
        /// Report from another authorized device on the same network.
        #[arg(long)]
        same_network: PathBuf,
        /// Report from an authorized device on a different network.
        #[arg(long)]
        other_network: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    let (report, name) = match cli.command {
        Command::Simulate => (
            Report::new(Kind::Simulated, None, scenarios::run_all().await),
            "simulated".into(),
        ),
        Command::Live {
            profile,
            authorized_by,
            label,
            ca_file,
        } => {
            ensure!(!authorized_by.trim().is_empty(), "--authorized-by is empty");
            let profile = Profile::load(&profile)?;
            let name = format!("live-{}", file_name(&label)?);
            let environment = Environment {
                profile: profile.name.clone(),
                label,
                authorized_by,
            };
            let engine = live::engine(ca_file)?;
            (live::run(&engine, &profile, environment).await, name)
        }
        Command::Compare {
            managed,
            same_network,
            other_network,
        } => {
            let other = other_network.map(|path| Report::load(&path)).transpose()?;
            let report = live::compare(
                &Report::load(&managed)?,
                &Report::load(&same_network)?,
                other.as_ref(),
            )?;
            (report, "comparison".into())
        }
    };
    for result in &report.results {
        println!(
            "{} {}: {}",
            if result.passed { "PASS" } else { "FAIL" },
            result.name,
            result.actual
        );
    }
    println!(
        "\n{} passed, {} failed\n{}",
        report.passed, report.failed, report.scope
    );
    report.save(&cli.out, &name)?;
    Ok(if report.failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn file_name(label: &str) -> Result<String> {
    let name: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let name = name.trim_matches('-').to_owned();
    ensure!(
        !name.is_empty(),
        "--label needs at least one letter or digit"
    );
    Ok(name)
}
