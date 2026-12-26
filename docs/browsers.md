# Using a browser with the local proxy

Any browser that supports an HTTP or SOCKS5 proxy can send its web traffic through
UNFS. This page covers Chromium-based browsers. The results marked "tested" are from
Chrome for Testing 161 on macOS in headless mode.

## What works

| Feature | HTTP proxy | SOCKS5 proxy |
|---|---|---|
| `https://` pages, HTTP/2 | Yes (tested) | Yes (tested) |
| `http://` pages | Yes (tested) | Yes (tested) |
| WebSockets | Yes (tested with `ws://`) | Yes (tested with `ws://`) |
| Names resolved by UNFS, not the browser | Yes | Yes |
| Proxy password | Yes, the browser asks for it | [Not supported by Chromium][proxy] |
| HTTP/3 (QUIC) | No, uses HTTP/2 (tested) | No, uses HTTP/2 (tested) |
| WebRTC over UDP | No, **bypasses the proxy** | No, **bypasses the proxy** |

**Use the HTTP proxy.** It does everything the SOCKS5 one does for a browser, supports
a password, and reports why a request failed (for example `403` for a blocked site).

UNFS does not decrypt HTTPS. The browser checks certificates itself, exactly as it
does without a proxy.

## Launching a test browser

First start UNFS with a `[local_proxy]` section, as shown in the
[README](../README.md#local-proxy). Then, on macOS:

```bash
open -na "Google Chrome" --args --user-data-dir="$(mktemp -d)" --no-first-run --proxy-server="http://127.0.0.1:7879" --webrtc-ip-handling-policy=disable_non_proxied_udp --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
```

On other systems, pass the same options to the browser's executable.

- `--user-data-dir` creates a separate, empty profile. Your normal browser, its
  sign-ins and the system proxy settings are untouched.
- `--proxy-server` has no fallback, so pages fail to load if UNFS is not running.
- `--webrtc-ip-handling-policy` stops WebRTC from sending UDP around the proxy. In
  the version tested, the similar `--force-webrtc-ip-handling-policy` had **no**
  effect.
- `--host-resolver-rules` stops the browser from resolving names itself, such as for
  prefetching. [Chromium recommends it][socks] because `--proxy-server` covers page
  loads only.

Do not add options that ignore certificate errors. Testing against a server with a
private certificate authority needs that authority to be trusted, not checks to be
turned off.

To confirm that traffic goes through UNFS, compare
`GET /api/v1/diagnostics` before and after loading a page: `connections.opened` grows.

## Limitations

- **`localhost` pages bypass the proxy** by default. Add
  `--proxy-bypass-list="<-loopback>"` to include them.
- **Command-line options can change** between browser versions. Repeat the WebRTC
  check when upgrading. An application such as Coast should set the equivalent
  policies through its browser engine instead.
- **Chromium opens a limited number of connections to one proxy** (32 by default).
  Pages that hold many connections open can delay others. HTTP/2 makes this rare.
- **Each plain `http://` request opens a new connection.**
- **Extensions and helper programs** may not follow the browser's proxy settings.

## Why there is no UDP

HTTP proxies carry UDP only with `CONNECT-UDP` (RFC 9298, MASQUE), and SOCKS5 only
with `UDP ASSOCIATE`. UNFS implements neither. SOCKS5 requests for it get the reply
"command not supported".

Implementing `UDP ASSOCIATE` would **not** help Chromium, which
[never uses SOCKS5 for UDP][proxy]. It would only help other SOCKS5 clients.

## Recommended next milestone

1. **Integration-test Coast's own browser engine** against the HTTP proxy, with an
   automated version of the checks above, including the WebRTC one.
2. **Pass connections to Coast without a shared port**, or give each launch a random
   password, so that other local programs cannot use the proxy.
3. **Only then consider UDP.** `CONNECT-UDP` is the useful option for browsers, but it
   needs an HTTP/3 or HTTP/2 proxy endpoint and support in the browser engine. HTTP/2
   works everywhere HTTP/3 does, so the gain is speed, not reach.

[proxy]: https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md
[socks]: https://www.chromium.org/developers/design-documents/network-stack/socks-proxy/
