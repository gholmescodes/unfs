# Filtering compatibility suite

`unfs-compat` measures how UNFS behaves when filtering technology is present, and
helps explain failures. It identifies filtering and reports it. It does not
disable, evade or hide from it.

**GoGuardian compatibility has not been established.** The simulated tests use
generic mock filters, and no run in a real GoGuardian environment has been
recorded. A simulated pass must not be described as GoGuardian compatibility.

## Simulated tests

```bash
cargo run -p unfs-compat -- simulate
```

This runs 26 scenarios against mock filters on loopback. It needs no internet
access or special permissions, and takes a few seconds. `cargo test --workspace`
runs the same scenarios.

| Category | What is simulated |
|---|---|
| DNS resolution behavior | Allowed names, non-existence answers, sinkhole addresses |
| HTTPS and TLS connectivity | TLS inspection with and without the CA installed, block page certificates |
| HTTP proxy compatibility | A filtering proxy that allows or refuses a site |
| SOCKS5 proxy compatibility | The same, over SOCKS5 |
| Connection timeout handling | Servers and proxies that never respond |
| Network interruption recovery | Resets, a DNS outage, a response cut short |
| DNS failure detection | Server errors, no answer, failover |
| Latency measurements | A server with a known delay |
| Connection error reporting | Refusals, resets, redirects, block pages, outages, privacy |
| Traffic leak detection | A required tunnel that is down, or becomes required midway |

The leak tests first confirm that their canary servers notice ordinary traffic, so
that seeing nothing means something. They cover traffic sent through UNFS, not
other programs on the machine.

## Reports

Each run writes a JSON and a Markdown report to `compat-reports/`; use `--out` to
choose another folder. Every test has its name, expected and actual behavior,
success or failure, latency, error details, and diagnostic information. The exit
code is 0 only if everything passed.

Live reports contain the URLs in the profile, server addresses and certificate
names. Treat them as internal to the organization.

## Testing in a real environment

Only do this with permission from the organization that runs the filter. The
report records who gave it.

1. Copy `compat/profiles/goguardian.toml`. With the administrator, choose sites that
   should be allowed and sites that should be filtered.
2. On the managed device, open each site in the managed browser. Record `works` or
   `blocked` as `browser` in the profile.
3. Run the profile on that device:

```bash
cargo run -p unfs-compat -- live --profile my-profile.toml --authorized-by "IT administrator" --label "managed laptop"
```

Live runs use the system's DNS and a direct connection, and cannot be given a
proxy, tunnel or other resolver. That way the filter applies as it would to any
ordinary application.

### Separating device from network filtering

On one device these usually look the same. Run the same profile on a second,
authorized device on the same network, and if possible on another network, then
compare:

```bash
cargo run -p unfs-compat -- compare --managed compat-reports/live-managed-laptop.json --same-network compat-reports/live-test-laptop.json --other-network compat-reports/live-other-network.json
```

| Managed device | Same network | Other network | Conclusion |
|---|---|---|---|
| Fails | Works | | Device-level filtering |
| Fails | Fails | Works | Network-level filtering |
| Fails | Fails | Fails | The site is probably unavailable |
| Fails | Fails | Not tested | Undetermined |

## Reading a diagnosis

Each diagnosis gives a likely origin, a confidence, the evidence, and a next step.

| Origin | Based on |
|---|---|
| DNS resolution | No answer, an error, non-existence, or a sinkhole address |
| Device-level filtering | A comparison of runs, or a known certificate |
| Network-level filtering | A comparison of runs, or a known certificate |
| TLS connection failure | An untrusted certificate. The report names its issuer |
| Browser-level restriction | UNFS reaches the site, but the managed browser does not |
| Ordinary network connectivity | The control sites fail too |
| Undetermined | The evidence fits more than one cause |

When TLS fails, the tool makes a second connection to read the certificate. It
always abandons that connection during the handshake and sends no request.

## How GoGuardian is expected to appear

This is based on GoGuardian's public documentation, read in December 2026, and
**has not been confirmed by testing**.

| Component | Documented behavior | Likely result in UNFS |
|---|---|---|
| [Browser extension](https://docs.goguardian.com/products/org-management/when-is-goguardian-active) | Filters inside the managed browser | Browser-level restriction |
| [GoGuardian App](https://docs.goguardian.com/products/gg-app/overview) | Proxies traffic on the device and decrypts TLS | TLS connection failure, until the inspection CA is configured |
| [GoGuardian DNS](https://docs.goguardian.com/products/admin/block-pages) | Blocks by DNS. HTTPS sites may show a certificate from `blocked.com-default.ws` | Network-level filtering |

**If the GoGuardian App causes TLS failures,** ask the administrator for the
inspection CA certificate. Pass it with `--ca-file`, or set `tls.extra_ca_files` in
the UNFS configuration. This lets the inspection work as the organization intends.
UNFS has no option to skip certificate checks.

**If UNFS reaches a site that only the browser blocks,** the policy does not cover
applications that use UNFS. The report marks a site that should have been filtered
as a failure. Tell the administrator, so they can decide how those applications
should be managed. This matters for Coast: a new browser is not covered by an
extension installed in another one.

**UNFS's own settings can also change what a filter sees.** Encrypted DNS, proxies
and tunnels may not be permitted on a managed device. Follow the organization's
policy when configuring them.

## Before claiming compatibility

A claim should name the GoGuardian component, version, platform and date, and rest
on live reports from an authorized environment where:

- every allowed site is reachable, and every filtered site is filtered;
- the results are the same on repeated runs;
- the administrator has confirmed the results against GoGuardian's own logs.

## Adding tests

Scenarios are in `compat/src/scenarios.rs`, and mock filters in `compat/src/mock.rs`.
To describe another filter, add a profile listing the text or certificate names
that identify its responses. Use only signs that are documented by its maker or
were seen in an authorized environment.
