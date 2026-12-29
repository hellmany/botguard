# HTTP headers and reverse proxies

Botguard reads metadata supplied by your trusted frontend. It does not
perform GeoIP database lookups or reverse DNS during requests. Configure
which headers to read through `Config.Headers` after `NewConfig(p)`.
Header names are case-insensitive.

## Default headers

| `HeaderConfig` field | Default header | Value / use |
|---|---|---|
| `IP` | `X-Real-IP` | Single IPv4 or IPv6 visitor address, without port |
| `ForwardedFor` | `X-Forwarded-For` | Comma-separated fallback address chain |
| `TrustedProxyCount` | `0` (integer, not a header) | Number of rightmost XFF entries to skip |
| `JA4` | `X-JA4` | Visitor TLS fingerprint; absent/`-` uses HTTP-header fingerprint |
| `ASN` | `X-ASN` | ASN such as `15169` or `AS15169` |
| `ASNOrg` | `X-Organization` | Network organization |
| `UsageType` | `X-Usertype` | Network usage, e.g. `hosting`, `residential`, `cellular`, `business` |
| `ConnectionType` | `X-Connectiontype` | Connection metadata, e.g. `Cellular`, `Corporate`, `Cable/DSL` |
| `Country` | `X-COUNTRYCODE` | Country code; extraction also falls back to `X-COUNTRYFRONT` |
| `HTTP2Fingerprint` | `X-Fingerprint` | HTTP/2 fingerprint from the frontend module |
| `Cloudflare` | `CF-Ray` | Cloudflare marker; can be replaced with a trusted flag |

`Host`, `User-Agent`, `Accept`, `Sec-Ch-Ua`, `Sec-Fetch-*`, `Referer`, cookies
and `X-Forwarded-Proto` are also used by the guard. Their names are not
remapped by `HeaderConfig`. `X-Forwarded-Proto: https` marks proxied requests
as HTTPS when setting secure cookies. Preserve the visitor's Host: it affects
per-host counters and routing.

An empty configurable header name disables reading that header, but may
activate a fallback. For example, an empty `IP` still permits XFF and socket
address resolution; an empty `Country` still permits `X-COUNTRYFRONT`.
Clearing `JA4` uses the ordinary HTTP-header fingerprint instead of disabling
fingerprint dimensions.

## Override header names in Go

```go
p := botguard.DefaultParams()
p.Redis = redisClient
p.Secret = os.Getenv("BG_SECRET")
p.CloudflareHeader = "X-Edge-Cloudflare"

p, err := botguard.LoadParamsFile("/etc/myapp/botguard.conf", p)
if err != nil {
    return err
}
cfg := botguard.NewConfig(p)
cfg.Headers.IP = "X-Visitor-IP"
cfg.Headers.ForwardedFor = "X-Visitor-Chain"
cfg.Headers.TrustedProxyCount = 1
cfg.Headers.JA4 = "X-Visitor-JA4"
cfg.Headers.ASN = "X-Visitor-ASN"
cfg.Headers.ASNOrg = "X-Visitor-Organization"
cfg.Headers.UsageType = "X-Visitor-Usage"
cfg.Headers.ConnectionType = "X-Visitor-Connection"
cfg.Headers.Country = "X-Visitor-Country"
cfg.Headers.HTTP2Fingerprint = "X-Visitor-HTTP2"
g, err := botguard.New(p.Redis, cfg)
```

All names except the Cloudflare marker are currently Go settings: a JSON
`"headers"` object is **not supported** and is rejected as unknown. JSON
`"cloudflare_header"` overrides `p.CloudflareHeader`. Set that in `Params` or
the file rather than only assigning `cfg.Headers.Cloudflare`: reload rebuilds
the Cloudflare setting from `Params`. Other customized `cfg.Headers` fields
are preserved across policy reloads.

### Address resolution and trusted IP skips

The main extractor tries:

1. A valid IP in the configured `IP` header.
2. The XFF entry at `len(entries) - 1 - TrustedProxyCount`, clamped to the first entry.
3. The socket address in `r.RemoteAddr`.

For example, `visitor, proxy-A, proxy-B` with `TrustedProxyCount=2` selects
`visitor`; the default of zero selects `proxy-B`. This setting selects an
entry, it does not verify the proxy's network. A valid `IP` header takes
precedence over XFF regardless of the count. IPv4 and IPv6 are supported.

**Current `Params.TrustedIPs` caveat:** the skip function built by `NewConfig`
separately reads the literal `X-Real-IP`, or the **leftmost** literal
`X-Forwarded-For` entry. It does not use renamed `cfg.Headers` fields,
`TrustedProxyCount` or `RemoteAddr`. If you change address header names, keep
these standard headers synchronized at the frontend for trusted-IP skips, or
implement a project `SkipFunc` using your trusted address source. This matters
when assessing whether a whitelisted monitor really bypasses the guard.
The helper accepts exact IPs and textual prefixes ending in a dot (for example
`"192.168."`); it is not a CIDR parser. IPv6 entries should be exact addresses.

## Minimal nginx proxy

This example uses standard nginx variables and a local Go backend. It passes
real IP and protocol, while clearing metadata the installation has not
configured so client-supplied values cannot masquerade as frontend evidence.
Use your actual upstream address and routing.

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;

    proxy_set_header X-JA4 "";
    proxy_set_header X-ASN "";
    proxy_set_header X-Organization "";
    proxy_set_header X-Usertype "";
    proxy_set_header X-Connectiontype "";
    proxy_set_header X-COUNTRYCODE "";
    proxy_set_header X-COUNTRYFRONT "";
    proxy_set_header X-Fingerprint "";
    proxy_set_header CF-Ray "";
}
```

For an origin directly reached by visitors, `$remote_addr` is the visitor.
Behind another proxy/CDN it is usually the proxy until trusted real-IP
restoration is configured. Do not copy client XFF blindly into a trusted
visitor address. The backend must only be reachable through the frontend
that sanitizes these headers.

nginx `proxy_set_header` directives are inherited only if the child level has
none of its own. Include your complete shared header snippet in every proxy
location that defines its own headers, including a separate `/__bg/` location.
Otherwise challenge requests may lose the original IP/protocol metadata.

## Add fingerprint and GeoIP metadata

Replace the clearing directives above with the appropriate frontend-generated
values **only if your nginx build actually defines those variables**:

```nginx
# nginx-ssl-fingerprint module:
proxy_set_header X-JA4 $http_ssl_ja4;
proxy_set_header X-Fingerprint $http2_fingerprint;

# Example names from a separately configured GeoIP/network database setup:
proxy_set_header X-ASN $geoip2_data_asn;
proxy_set_header X-Organization $organization;
proxy_set_header X-Usertype $geoip2_data_user_type;
proxy_set_header X-Connectiontype $geoip2_data_connection_type;
proxy_set_header X-COUNTRYCODE $geoip2_data_country_code;
```

Those GeoIP names are installation-specific, not built-in nginx variables.
Installing a module does not automatically declare them: the relevant database
blocks/maps must define each name used. Leave unavailable fields empty and run
`nginx -t` before reloading. An unknown variable prevents nginx from starting.
Use a single `$` in a real nginx file; `$$` is only escaping for an outer
template system that requires it.

Without ASN metadata, search-bot ASN verification lacks its network evidence.
Without JA4, fingerprint rate dimensions still use an HTTP-header fallback.
An HTTP/2 fingerprint is separate from JA4 and does not restore original
ordinary-header ordering from Go's `http.Header` map.

## Cloudflare and mixed direct/CDN traffic

The origin sees a Cloudflare connection, so its TLS/HTTP2 fingerprint cannot
be compared with the visitor's browser. Botguard skips HTTP/2 browser-order
checks when the configured Cloudflare marker is true. It does **not** disable
all rate or behavioral protection for Cloudflare requests.

If all requests to a listener are verified Cloudflare traffic, configure your
frontend to restore the visitor IP from `CF-Connecting-IP` using trusted
Cloudflare source networks, then forward the restored address as `X-Real-IP`.
On mixed direct/CDN listeners, emit a server-computed flag based on the
verified peer and strip client-supplied markers from direct requests:

```go
p.CloudflareHeader = "X-From-Cloudflare"
```

Equivalent JSON:

```json
{"cloudflare_header": "X-From-Cloudflare"}
```

Have nginx write `1` for verified Cloudflare requests and `0` for direct
requests. Empty, `-`, `0`, `false` and `off` mean false; other nonempty values
mean true. A client-supplied `CF-Ray` alone is not proof of a Cloudflare peer.
Forward client JA4 only if your edge provides and authenticates it; otherwise
clear the origin's own TLS fingerprint for CDN requests so it is not treated
as a visitor identity. The guard does not obtain a visitor's JA4 merely from
recognizing Cloudflare.

Keep Cloudflare source network configuration current through your existing
infrastructure process. Do not trust `CF-Connecting-IP` from arbitrary peers.
Also preserve the visitor protocol at the trusted edge: `$scheme` represents
the edge-to-origin connection and may be HTTP even when the visitor used HTTPS.

## Response headers and caching

| Header | Meaning |
|---|---|
| `X-BG-Score` | Evaluated score |
| `X-BG-Decision` | Evaluated decision; monitor mode can report a challenge without enforcing it |
| `X-BG-Mode: monitor` | Enforcement is off |
| `X-BG-Trk` | Optional tracking identifier when `TrackingCookie` is configured |
| `Retry-After` | Retry hint on challenge/block responses |
| `Cache-Control` | Challenge/verification responses prevent caching |

These output names are fixed. Disabled/skipped requests expose passive verdict
context without adding guard response headers. Proxy logs can include
`$upstream_http_x_bg_decision`, `$upstream_http_x_bg_score` and
`$upstream_http_x_bg_trk` to correlate backend decisions.

Do not cache `/__bg/`, clearance-cookie responses or challenge pages, and do
not serve stale content on the guard's challenge status (503 by default).
See [frontend cache requirements](../README.md#frontend-requirements).
