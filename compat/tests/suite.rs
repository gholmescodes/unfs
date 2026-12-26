#![allow(clippy::unwrap_used)] // Test helpers may panic.

use std::path::Path;

use unfs::Engine;
use unfs_compat::diagnose::Origin;
use unfs_compat::live::{Profile, compare, run};
use unfs_compat::mock::{BLOCK_PAGE_TEXT, Behavior, Dns, Web};
use unfs_compat::report::{Category, Environment, Kind, Report};
use unfs_compat::scenarios;

#[tokio::test]
async fn every_simulated_scenario_passes_and_every_category_is_covered() {
    let report = Report::new(Kind::Simulated, None, scenarios::run_all().await);
    let failures: Vec<_> = report.results.iter().filter(|r| !r.passed).collect();
    assert!(failures.is_empty(), "{failures:#?}");
    for category in [
        Category::DnsResolution,
        Category::TlsConnectivity,
        Category::HttpProxy,
        Category::Socks5Proxy,
        Category::Timeouts,
        Category::InterruptionRecovery,
        Category::DnsFailureDetection,
        Category::Latency,
        Category::ErrorReporting,
        Category::LeakDetection,
    ] {
        assert!(report.results.iter().any(|r| r.category == category));
    }
    assert!(
        report
            .to_markdown()
            .contains("not evidence of compatibility")
    );
}

#[test]
fn the_shipped_profile_is_valid() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles/goguardian.toml");
    let profile = Profile::load(&path).unwrap();
    assert_eq!(profile.signs.certificate.len(), 1);
}

async fn live(dns: &Dns, profile: &str) -> Report {
    let config = format!(
        "[[dns.resolvers]]\nname='mock'\nprotocol='udp'\naddress='127.0.0.1'\nport={}",
        dns.port
    );
    let engine = Engine::new(toml::from_str(&config).unwrap()).unwrap();
    engine.start().unwrap();
    let environment = Environment {
        profile: "test".into(),
        label: "test".into(),
        authorized_by: "test".into(),
    };
    run(&engine, &toml::from_str(profile).unwrap(), environment).await
}

fn profile(control: u16, sites: &str) -> String {
    format!(
        "name='t'\ndescription='t'\ncontrols=['http://control.test:{control}/']\n{sites}\n\
         [[signs.body]]\ncontains='{BLOCK_PAGE_TEXT}'\nindicates='undetermined'\n"
    )
}

fn site(host: &str, port: u16, expect: &str, browser: &str) -> String {
    format!("[[sites]]\nurl='http://{host}:{port}/'\nexpect='{expect}'\nbrowser='{browser}'\n")
}

#[tokio::test]
async fn live_runs_judge_sites_against_the_policy() {
    let dns = Dns::start().await.unwrap();
    let web = Web::start(Behavior::Serve, None).await.unwrap();
    let filter = Web::start(Behavior::ShowBlockPage, None).await.unwrap();
    let (good, bad) = (web.address.port(), filter.address.port());
    let sites = [
        site("fine.test", good, "reachable", "works"),
        site("page.test", bad, "filtered", "blocked"),
        site("blocked.test", good, "filtered", "blocked"),
        // The browser blocks this, but UNFS is not covered by the policy.
        site("extension.test", good, "filtered", "blocked"),
        // A closed port is an outage, which must not count as filtering.
        site("down.test", 1, "filtered", "not_tested"),
    ];
    let report = live(&dns, &profile(good, &sites.concat())).await;
    let summary: Vec<_> = report
        .results
        .iter()
        .map(|r| (r.passed, r.diagnosis.as_ref().unwrap().origin))
        .collect();
    assert_eq!(
        summary,
        [
            (true, Origin::None),
            (true, Origin::None),
            (true, Origin::Undetermined),
            (true, Origin::DnsResolution),
            (false, Origin::BrowserRestriction),
            (false, Origin::Undetermined),
        ]
    );
}

#[tokio::test]
async fn reports_survive_saving_and_can_be_compared() {
    let dns = Dns::start().await.unwrap();
    let web = Web::start(Behavior::Serve, None).await.unwrap();
    let port = web.address.port();
    let profile = profile(port, &site("site.test", port, "reachable", "not_tested"));
    let good = live(&dns, &profile).await;
    web.behavior.set(Behavior::ShowBlockPage);
    let bad = live(&dns, &profile).await;

    let directory = tempfile::tempdir().unwrap();
    bad.save(directory.path(), "bad").unwrap();
    let bad = Report::load(&directory.path().join("bad.json")).unwrap();

    let origin = |report: Report| report.results[1].diagnosis.as_ref().unwrap().origin;
    let device = compare(&bad, &good, None).unwrap();
    assert_eq!(origin(device), Origin::DeviceFiltering);
    let network = compare(&bad, &bad, Some(&good)).unwrap();
    assert_eq!(origin(network), Origin::NetworkFiltering);

    let simulated = Report::new(Kind::Simulated, None, Vec::new());
    assert!(compare(&simulated, &good, None).is_err());
}
