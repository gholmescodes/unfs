# UNFS

**A networking engine that keeps traffic on the route you chose, and tells you why
when it can't.**

UNFS (Unified Network Foundation System) is written in Rust. Applications embed it as
a library or run it alongside themselves. It decides how each connection leaves the
machine, resolves names over encrypted DNS, and blocks traffic rather than letting it
slip around a proxy or VPN.

```mermaid
flowchart LR
    app["Your app<br/>(Rust library)"] --> engine
    browser["Browser or any program<br/>(local HTTP / SOCKS5 proxy)"] --> engine
    engine["<b>UNFS engine</b><br/>rules · failover · DNS"]
    engine --> direct["Direct"]
    engine --> proxy["HTTP, HTTPS or<br/>SOCKS5 proxy"]
    engine --> tunnel["Existing VPN<br/>interface"]
    engine -.-> block["Blocked"]
```

> **Status: early.** The features listed below work and are tested, but the API may
> change, and the code has not had an independent security review.

[What it is](#what-unfs-is) ·
[Quick start](#quick-start) ·
[Ways to use it](#ways-to-use-it) ·
[Common setups](#common-setups) ·
[What works](#what-works) ·
[Security](#security) ·
[Development](#development) ·
[License and credit](#license-and-credit)

## What UNFS is

Most applications hand their connections to the operating system and hope for the
best. If a proxy fails, a VPN drops or a DNS server stops answering, the application
often can't tell what happened, and its traffic may go out some other way.

UNFS sits between an application and the network and takes charge of that. You describe
the policy once, in a configuration file or in code, and every connection follows it.

For each connection, UNFS:

1. **Checks that sending is allowed.** If you require a VPN and it is down, everything
   stops here.
2. **Picks a route** using your rules: direct, through a proxy, through a VPN, or
   blocked.
3. **Finds the address** using the DNS servers you chose, encrypted if you like. If a
   proxy is used, the proxy does this instead, so local DNS never sees the name.
4. **Connects**, and tries the next route on your list if that fails. It never tries
   one you didn't list.
5. **Reports what happened:** the route, the time taken, and the reason for any
   failure.

### Who it is for

- **Browsers and desktop apps** that offer privacy or proxy settings and need them to
  hold up when something fails. The first will be Coast, a privacy-focused browser, but
  nothing in UNFS depends on it.
- **Developer tools and services** that need different routes for different
  destinations.
- **Anyone running existing programs** who wants to put them behind one policy, using
  the local proxy.

### Why not build it yourself

Each part looks simple, but small mistakes leak data. UNFS handles the ones that are
easy to miss:

- **Proxies that don't leak DNS.** The name goes to the proxy, not to local DNS.
- **Failover that doesn't quietly go direct.** Only the routes you list are tried.
- **A kill switch that covers every socket UNFS opens**, including those for DNS and
  QUIC.
- **Failures that explain themselves**, without keeping a history of where you went.

### What it is not

- **Not a VPN.** It uses one you already have, such as WireGuard.
- **Not a system-wide firewall.** It only controls traffic that is sent through it.
- **Not an anonymity network**, and not a way around the controls of a school or
  workplace network. It does not disguise its traffic.

## Quick start

You need [rustup](https://rustup.rs) and a C compiler. The right Rust version is
installed automatically.

```bash
git clone https://github.com/gholmescodes/unfs.git && cd unfs
```

```bash
cargo build --release
```

Make a request using the example configuration, which has encrypted DNS turned on:

```bash
./target/release/unfs --config unfs.example.toml check https://example.com/
```

The answer shows the route taken, how the name was resolved, and how long each step
took.

| Command | What it does |
|---|---|
| `unfs check <url>` | Makes a real request and reports the route and timings |
| `unfs resolve <name>` | Resolves a name with the configured DNS servers |
| `unfs validate` | Checks the configuration and prints it with defaults filled in |
| `unfs run` | Runs the management API, and the local proxy if configured |

All of them accept `--config <file>`.

## Ways to use it

### As a Rust library

UNFS is not on crates.io yet, so depend on the repository:

```toml
[dependencies]
unfs = { git = "https://github.com/gholmescodes/unfs" }
```

```rust
use unfs::{Engine, EngineConfig, Target};

let engine = Engine::new(EngineConfig::default())?;
engine.start()?;

let stream = engine.connect(&Target::new("example.com", 443)?).await?;
println!("connected via {}", stream.route.outbound);
```

`connect` returns a Tokio stream. There are also `connect_tls`, `connect_quic`,
`connect_http`, `resolve` and `check`. Implement `SecretStore` to supply proxy
passwords from somewhere other than the environment, such as an OS keychain.

### As a local proxy

Browsers and other programs can send their traffic through UNFS by using it as a
proxy. Add this to a configuration file, here `my.local.toml`:

```toml
[local_proxy]
listen = "127.0.0.1:7879"
```

```bash
./target/release/unfs --config my.local.toml run
```

HTTP and SOCKS5 share the port:

```bash
curl -x http://127.0.0.1:7879 https://example.com/
```

```bash
curl -x socks5h://127.0.0.1:7879 https://example.com/
```

Without a password, any program on the machine can use the proxy.
[Using a browser](docs/browsers.md) shows how to launch a separate Chromium through
it, and how to stop WebRTC from bypassing it.

### As a service with an API

`unfs run` also serves a management API on `127.0.0.1:7878`. The program that launches
UNFS chooses a random token of at least 32 characters and passes it in
`UNFS_API_TOKEN`. If you start it in a terminal without one, a token is generated and
shown once.

```bash
curl -H "Authorization: Bearer $UNFS_API_TOKEN" http://127.0.0.1:7878/api/v1/status
```

| Endpoint | Purpose |
|---|---|
| `GET /health` | Whether it is running. The only endpoint without a token |
| `GET /api/v1/status` | Engine state, tunnel state, open connections |
| `GET /api/v1/config` | Active configuration. Contains secret references, never secrets |
| `POST /api/v1/config` | Replaces the engine configuration |
| `GET /api/v1/diagnostics` | Resolver and route health, timings, recent errors |
| `POST /api/v1/diagnostics/check` | `{"url": "https://…"}` makes a test request |

`POST /api/v1/config` takes the contents of the `[engine]` section as JSON and
**replaces all of it**: anything left out returns to its default, DNS included. To
change one setting, fetch the configuration, edit it and send it back. Changes last
until UNFS exits, and do not affect `[local_proxy]`.

## Common setups

Each of these is a complete configuration file. Check yours with `unfs validate`. For
every setting, see [unfs.example.toml](unfs.example.toml).

**Block everything unless the VPN is up**

```toml
[engine.tunnel]
interface = "utun4"                  # wg0 on Linux, for example
expected_network = "10.64.0.0/16"    # makes sure it is your VPN's interface
required = true
```

**Encrypted DNS, with a backup server**

```toml
[[engine.dns.resolvers]]
name = "cloudflare"
protocol = "https"
address = "1.1.1.1"
server_name = "cloudflare-dns.com"

[[engine.dns.resolvers]]
name = "quad9"
protocol = "tls"
address = "9.9.9.9"
server_name = "dns.quad9.net"
```

**Use a proxy for one domain, and block another**

```toml
[[engine.proxies]]
name = "work"
protocol = "https"
host = "proxy.example.com"
port = 443
auth = { username = "me", password_ref = "env:UNFS_SECRET_WORK_PROXY" }

[[engine.routing.rules]]
name = "work-sites"
domains = ["*.corp.example"]
outbounds = ["proxy:work"]           # no "direct" here, so it never goes direct

[[engine.routing.rules]]
name = "no-ads"
domains = ["ads.example", "*.ads.example"]
outbounds = ["block"]
```

The password is read from the environment variable `UNFS_SECRET_WORK_PROXY`.
Passwords written into the file itself are refused.

## What works

| Area | Available | Not yet |
|---|---|---|
| **Upstream proxies** | HTTP, HTTP over TLS, SOCKS5, passwords | UDP and QUIC through a proxy |
| **Local proxy** | HTTP and SOCKS5 on one port, optional password | UDP; connection reuse for plain `http://` |
| **DNS** | System, UDP, TCP, DNS-over-TLS, DNS-over-HTTPS, caching, failover | DNSSEC validation, `/etc/hosts`, `.local` names |
| **Routing** | Rules by domain, network and port; failover; blocking; choice of interface | |
| **VPN** | Attaching to an existing interface; blocking traffic while it is down | Starting or configuring a VPN |
| **Connections** | TCP, TLS 1.2 and 1.3, QUIC | |
| **Secrets** | Environment variables, or your own `SecretStore` | Built-in OS keychain support |
| **API** | Status, configuration, diagnostics, test requests | Saving changes; a TypeScript SDK |

**Platforms:** developed and tested on macOS. Linux support for binding to an interface
or VPN is written but untested. On other systems, setups that need it fail rather than
leak.

## Security

- TLS certificates are always verified. There is no option to turn that off.
- Encrypted DNS never falls back to unencrypted DNS unless you allow it.
- The management API and local proxy only listen on this machine.
- By default, destinations appear in neither logs nor diagnostics.

Two limits matter most. UNFS only protects traffic that is sent through it, so it is
not a firewall for the whole system. And "VPN is up" means that its interface exists
with the expected address, not that the VPN itself is working correctly. The
[security model](docs/architecture.md#security-model) lists the rest.

## Development

```
engine/   the `unfs` library
daemon/   the `unfs` command and management API
compat/   filtering compatibility test suite
docs/     design, browser and compatibility guides
```

| Document | What it covers |
|---|---|
| [Architecture](docs/architecture.md) | How the modules fit together, and the security model |
| [Using a browser](docs/browsers.md) | Chromium setup, what works, what bypasses a proxy |
| [Filtering compatibility](docs/compatibility.md) | How UNFS behaves alongside network filters. GoGuardian compatibility has not been established |

Tests use mock servers on the local machine and need no internet access:

```bash
cargo test --workspace
```

Before proposing a change, also run:

```bash
cargo fmt --check && cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Logs are JSON on stderr. Set `UNFS_LOG` to change what is logged, for example
`UNFS_LOG=unfs=debug`.

UNFS is built on [Tokio](https://tokio.rs),
[Rustls](https://github.com/rustls/rustls),
[Quinn](https://github.com/quinn-rs/quinn),
[Hickory DNS](https://github.com/hickory-dns/hickory-dns),
[Hyper](https://hyper.rs) and [Axum](https://github.com/tokio-rs/axum). It does not
implement any cryptography or VPN protocol of its own.

## License and credit

Copyright 2026 Yellowstone Software Company, Inc. and the UNFS contributors. Licensed
under the [Apache License 2.0](LICENSE).

You may use, change and distribute UNFS, including in commercial and closed-source
products. **If you distribute it, or anything built on it, you must give credit:**

- Include a copy of the [license](LICENSE).
- Include the text of the [NOTICE](NOTICE) file where people can read it: in your own
  notices file, in your documentation, or on a screen such as "About" or "Open source
  licenses".
- Say so in any UNFS files you changed.

For example:

> This product includes UNFS, developed by Yellowstone Software Company, Inc.
> (https://github.com/gholmescodes/unfs).

This is a summary; the license itself is what applies. It includes a patent grant and
comes with no warranty. Contributions are accepted under the same license.
