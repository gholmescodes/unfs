# Architecture

## Crates

`engine/` is the library (`unfs`). It knows nothing about the daemon, and runs on
the Tokio runtime of whatever application embeds it. `daemon/` adds a command line
and an HTTP API on top of the library's public API, and has no networking logic of
its own. `compat/` is a separate test tool built on the same public API; see
[compatibility.md](compatibility.md).

| Engine module | Responsibility |
|---|---|
| `config` | Settings and their validation. No I/O |
| `target`, `secret` | Validated destinations; secrets and references to them |
| `transport` | Creates every socket. TCP, TLS, QUIC, connection tracking |
| `proxy` | Speaks HTTP `CONNECT` and SOCKS5 over an existing stream |
| `dns` | Resolvers, cache, resolver health |
| `routing` | Chooses which outbounds may carry a connection, and their order |
| `tunnel` | Watches the VPN interface and guards against leaks |
| `diagnostics` | Bounded in-memory record of events and timings |
| `engine` | Lifecycle, and the only place where the modules are combined |
| `check` | End-to-end test requests |
| `local_proxy` | HTTP and SOCKS5 server on loopback, for other programs |

`proxy`, `routing` and `diagnostics` never open sockets. `routing` does not know how
to connect, and `transport` does not know why it was asked to.

## Opening a connection

```
connect(target)
  engine      running? is a required tunnel up?
  routing     first matching rule -> ordered outbounds, or blocked
  for each outbound, until one works:
    engine    outbound -> egress (which interface) + resolver
    dns       name -> addresses       (for a proxy: the proxy's own name only)
    transport race addresses -> TCP
    proxy     handshake, passing on the unresolved destination name
  diagnostics record the result
  transport   wrap the stream so that it is counted and can be cut off
```

Failover only moves between outbounds listed for the matching rule. An outbound
that keeps failing is tried last for 30 seconds. A destination that refuses the
connection does not count against the proxy that tried it.

## Egress: the choke point

Every socket, including those Hickory uses for DNS and Quinn uses for QUIC, is
created by `transport::Egress`:

- `System` follows the OS routing table.
- `Interface` binds to a named interface.
- `Guarded` asks the tunnel for permission each time.

With `tunnel.required = true`, everything uses `Guarded`. The interface is checked
when each socket is opened, so protection does not depend on the monitoring task
noticing a change. Sockets are bound to the interface, so an established
connection cannot move to another one if the tunnel goes away.

## Local proxy

`LocalProxy` is a client of the engine's public API: each request becomes a call to
`connect` or `connect_http`. Routing, tunnel protection and policy changes therefore
apply to it without any code of its own.

The first byte tells SOCKS5 from HTTP. Names are passed to the engine unresolved.
Plain HTTP requests are rewritten to remove connection headers and the client's
proxy password, and nothing identifying the proxy is added.

A malformed request is refused before the engine is asked for a connection. When a
client leaves, whatever was being done for it is cancelled.

| Limit | Value |
|---|---|
| Clients at once, open tunnels included | 1024; others wait to be accepted |
| Time to complete a handshake or request head, or to sit idle between requests | 30 s |
| Silence in a tunnel after one side has finished | 60 s |
| Silence in a tunnel while both sides are open | Unlimited, as WebSockets need |

Each tunnel uses two file descriptors. macOS allows 256 per process by default in some
environments, which is reached well before 1024 clients. New connections then wait or fail.

When the daemon stops, it closes proxy traffic first and then gives API clients two
seconds to finish.

## Changing configuration

All state derived from a configuration lives in one immutable value, which
`apply_config` replaces in a single step. An invalid configuration changes
nothing. If routing, proxies or the tunnel changed, connections made under the old
policy are closed, and attempts still in progress are abandoned. Other changes
leave connections open.

## Security model

UNFS protects against:

- **Eavesdropping and impersonation.** Certificates are always verified, and there
  is no option to disable that. Encrypted DNS never falls back to plaintext unless
  configured to.
- **Traffic leaking around a proxy or tunnel**, as described above. QUIC fails
  if the only route is a proxy.
- **Credential exposure.** Configuration holds references such as
  `env:UNFS_SECRET_NAME`. Only variables with that prefix can be read, so the API
  cannot be used to extract others. Sending a password to a remote proxy
  unencrypted needs explicit consent.
- **Misuse of the management API** by websites and other local users: loopback
  only, a `Host` check against DNS rebinding, and a bearer token.
- **Diagnostics becoming a browsing history.** Destinations are discarded unless
  `record_targets` is on.

Limits to be aware of:

- **Only traffic sent through UNFS is covered.** It is not a system firewall.
- **"Tunnel up" means the interface exists with the expected address.** It does
  not prove that the VPN server is reachable or that the VPN encrypts correctly.
  Set `expected_network`; on macOS, `utunN` names are reused by unrelated services.
- **A required tunnel also applies to local addresses**, so a proxy on `127.0.0.1`
  or a server on the LAN should not be expected to work while it is on.
- **`interface:<name>` routes resolve names over the normal route.** Only `tunnel`
  routes and required tunnels also carry DNS.
- **Certificate revocation is not checked.** Trust comes from the bundled Mozilla
  roots plus `tls.extra_ca_files`. The operating system's store is not used, because
  OS verifiers may make network requests that UNFS cannot route.
- **DNS answers are not validated with DNSSEC.**
- **Without a password, any program or user on the machine can use the local proxy**,
  including the upstream proxy or tunnel behind it. Such a program can use the VPN, use
  an upstream proxy without knowing its password, reach servers that only this machine
  may reach, and have its traffic attributed to you. Loopback keeps out other
  machines, but not other accounts on this one. Web pages cannot use it: a browser
  cannot be made to send proxy requests to an address of the page's choosing.
- **Setting a password** makes HTTP and SOCKS5 clients authenticate, which Chromium
  only supports for HTTP. Attempts are not rate-limited, so use a long random value.
  The password crosses loopback unencrypted, which an administrator could observe.
- **The local proxy only covers what a program sends to it.** The program must be set
  up not to bypass it, for example with WebRTC, or by resolving names itself.
- **Anyone holding the API token controls the engine**, and can turn protection off.
- **Enabling logs for the DNS library** through `UNFS_LOG` can log queried names.
- UNFS does not disguise its traffic, and is not meant to evade network
  administrators' controls.

## Cloudflare and other hosted services

The engine must run on the user's device, since it opens local sockets. It has no
dependency on Cloudflare. Hosted parts, such as configuration distribution or
account management, can later be separate services that a local client talks to,
handing the engine an `EngineConfig` as JSON. That configuration should be signed
and verified before it is applied, because it controls where traffic goes.
