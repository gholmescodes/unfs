# UNFS

UNFS (Unified Network Foundation System) is a networking engine that
applications embed or run alongside themselves. It decides how each connection
leaves the machine (directly, through a proxy, or through a VPN tunnel),
resolves names over encrypted DNS, and explains what happened when something
fails.

Its first user will be Coast, a privacy-focused desktop browser, but nothing in
UNFS depends on Coast.

**Status: first milestone.** The features below work and are tested. The API may
still change, and the code has not had an independent security review.

## Why

Applications that care about privacy keep rebuilding the same things: proxy
support that does not leak DNS, failover that does not quietly go direct, and a
kill switch that covers every socket. UNFS puts them in one place, behind one
policy.

## Quick start

Needs [rustup](https://rustup.rs) and a C compiler. `rust-toolchain.toml` selects
the Rust version.

```bash
cargo build --release
```

```bash
./target/release/unfs --config unfs.example.toml check https://example.com/
```

| Command | What it does |
|---|---|
| `unfs run` | Runs the engine and management API until interrupted |
| `unfs validate` | Checks the configuration and prints it with defaults filled in |
| `unfs resolve <name>` | Resolves a name with the configured resolvers |
| `unfs check <url>` | Makes a real request and reports route and timings |

All of them accept `--config <file>`. See
[unfs.example.toml](unfs.example.toml) for the settings. Logs are JSON on
stderr; `UNFS_LOG` sets the filter.

### Management API

`unfs run` listens on `127.0.0.1:7878`. The program that launches it supplies a
random token of at least 32 characters in `UNFS_API_TOKEN`. In a terminal, a
token is generated and shown once if you do not set one.

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness. The only endpoint without a token |
| `GET /api/v1/status` | Engine state, tunnel state, open connections |
| `GET /api/v1/config` | Active configuration. Contains secret references, never secrets |
| `POST /api/v1/config` | Replaces the engine configuration |
| `GET /api/v1/diagnostics` | Resolver and route health, timings, recent errors |
| `POST /api/v1/diagnostics/check` | `{"url": "https://…"}`: makes a test request |

```bash
curl -H "Authorization: Bearer $UNFS_API_TOKEN" http://127.0.0.1:7878/api/v1/status
```

`POST /api/v1/config` takes the contents of the `[engine]` section as JSON and
**replaces the whole configuration**: anything left out returns to its default,
DNS included. To change one setting, fetch the configuration, edit it and send it
back. Changes last until the daemon exits.

### Local proxy

Programs with their own network stack, such as browsers, can send their traffic
through UNFS by using it as a proxy. Turn it on in the configuration:

```toml
[local_proxy]
listen = "127.0.0.1:7879"
```

HTTP and SOCKS5 clients share that port:

```bash
curl -x http://127.0.0.1:7879 https://example.com/
```

```bash
curl -x socks5h://127.0.0.1:7879 https://example.com/
```

[docs/browsers.md](docs/browsers.md) explains how to launch a separate Chromium
through it, and what does not go through a proxy.

Without `auth`, any program on the machine can use it. Changes to this section need
a restart. Rust applications can start one with `LocalProxy::bind`.

### As a library

```rust
use unfs::{Engine, EngineConfig, Target};

let engine = Engine::new(EngineConfig::default())?;
engine.start()?;
let stream = engine.connect(&Target::new("example.com", 443)?).await?;
```

`connect` returns a Tokio stream. There are also `connect_tls`, `connect_quic`,
`connect_http`, `resolve` and `check`. Implement `SecretStore` to supply proxy
passwords from an OS keychain.

## Layout

```
engine/   the `unfs` library, one module per area
daemon/   the `unfs` command and management API
compat/   filtering compatibility test suite
docs/     architecture and security notes
```

[docs/architecture.md](docs/architecture.md) explains how the modules work
together, along with the security model and its limits.

## Testing

```bash
cargo test --workspace
```

Tests run against mock HTTP, SOCKS5, DNS, TLS and QUIC servers on loopback and
need no internet access. Before submitting a change, also run:

```bash
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings
```

### Filtering compatibility

`unfs-compat` checks how UNFS behaves alongside DNS, TLS and proxy filters, and
helps tell where a failure comes from:

```bash
cargo run -p unfs-compat -- simulate
```

See [docs/compatibility.md](docs/compatibility.md) for reports, testing in
authorized environments, and GoGuardian. Compatibility with GoGuardian has not been
established.

## What works

- **Proxies:** HTTP, HTTP over TLS, and SOCKS5, with password authentication.
  Destination names go to the proxy and never to local DNS.
- **DNS:** system, UDP, TCP, DNS-over-TLS and DNS-over-HTTPS, with caching,
  failover and health tracking.
- **Routing:** rules by domain, network and port; ordered failover; blocking;
  binding to an interface.
- **Tunnel guard:** attaches to an existing WireGuard or VPN interface, and
  blocks all UNFS traffic while a required tunnel is down.
- **Local proxy:** HTTP (`CONNECT` and plain requests) and SOCKS5 on one loopback
  port, with an optional password.
- **Transports:** TCP with address racing, TLS 1.2 and 1.3, QUIC.
- **Diagnostics:** status, timings and errors, without recording destinations
  unless asked to.

Interface binding is implemented for macOS and Linux, but **has only been tested
on macOS**. On other systems, anything that needs it fails instead of leaking.

## What does not exist yet

- UDP through the local proxy, so browsers using it fall back from HTTP/3
- Connection reuse for plain `http://` requests through the local proxy
- Starting or configuring a VPN; UNFS only attaches to one
- QUIC or other UDP traffic through proxies
- DNSSEC validation, `/etc/hosts`, and `.local` (mDNS) names
- An OS keychain integration, and saving configuration changes made over the API
- A TypeScript SDK, and hosted coordination services

## Technology

Rust and Tokio, with Quinn (QUIC), Rustls (TLS), Hickory (DNS), Hyper (HTTP) and
Axum (management API). Rustls uses the `aws-lc-rs` backend, because it supports
post-quantum key exchange and rustls has deprecated its `ring` backend for lacking
it.

## License

[Apache-2.0](LICENSE)
