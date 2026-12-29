# HTTP headers and reverse proxies

Botguard reads metadata supplied by your trusted frontend. It does not
perform GeoIP database lookups or reverse DNS during requests. Configure
which headers to read through JSON `headers`, Go `Params.Headers`, or
`Config.Headers` after `NewConfig(p)` (v0.1.10+).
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

| `UserAgent` | `User-Agent` | UA classification, bot detection and fingerprint |
| `Referer` | `Referer` | Traffic source and challenge referrer restoration |
| `ForwardedProto` | `X-Forwarded-Proto` | `https` marks proxied requests as secure |
| `CountryFallback` | `X-COUNTRYFRONT` | Fallback country header |
| `Accept`, `AcceptLanguage`, `AcceptEncoding` | `Accept`, `Accept-Language`, `Accept-Encoding` | HTTP fallback fingerprint inputs |
| `SecCHUA`, `SecFetchMode`, `SecFetchSite` | `Sec-Ch-Ua`, `Sec-Fetch-Mode`, `Sec-Fetch-Site` | HTTP fallback fingerprint inputs |
| `UpgradeInsecureRequests` | `Upgrade-Insecure-Requests` | HTTP fallback fingerprint input |

`Host` remains Go's `r.Host`, and cookie parsing follows standard HTTP cookie
handling. Preserve the visitor's Host: it affects per-host counters and routing.
Application callbacks such as `SkipFunc` receive the original request; if they
call `r.UserAgent()` themselves, that still reads the standard `User-Agent`.
Header remapping affects Botguard's extractor, not arbitrary application code.

## Override header names in JSON

```json
{
  "config_reload_interval": "5s",
  "headers": {
    "ip": "X-Visitor-IP",
    "forwarded_for": "X-Visitor-Chain",
    "trusted_proxy_count": 0,
    "user_agent": "X-Visitor-UA",
    "ja4": "X-Visitor-JA4",
    "asn": "X-Visitor-ASN",
    "asn_org": "X-Visitor-Organization",
    "usage_type": "X-Visitor-Usage",
    "connection_type": "X-Visitor-Connection",
    "country": "X-Visitor-Country",
    "country_fallback": "",
    "http2_fingerprint": "X-Visitor-HTTP2",
    "cloudflare": "X-From-Cloudflare",
    "forwarded_proto": "X-Visitor-Proto",
    "referer": "Referer"
  }
}
```

Only supplied fields change; `{}` changes nothing. An empty string disables
reading that named header. Removing a field on reload restores its original
application base. The full [example file](../botguard.example.json) lists
all header settings, including the HTTP fallback fingerprint inputs.
`trusted_proxy_count` must be a nonnegative integer; names must be valid HTTP
header tokens. Unknown fields and `null` are rejected.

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

Set `p.Headers.UserAgent`, `p.Headers.Country`, etc. before loading the file
to establish application defaults. File fields then override them. Explicit
`cfg.Headers` changes made after `NewConfig(p)` have the final say and remain
in force across reloads. Avoid these final overrides for fields you want to
control through JSON.

`cloudflare_header` / `p.CloudflareHeader` remain a compatibility alias. A
nested JSON `headers.cloudflare` wins when both appear. Prefer the nested
field for new configurations.

### Address resolution and trusted IP skips

The main extractor tries:

1. A valid IP in the configured `IP` header.
2. The XFF entry at `len(entries) - 1 - TrustedProxyCount`, clamped to the first entry.
3. The socket address in `r.RemoteAddr`.

For example, `visitor, proxy-A, proxy-B` with `TrustedProxyCount=2` selects
`visitor`; the default of zero selects `proxy-B`. This setting selects an
entry, it does not verify the proxy's network. A valid `IP` header takes
precedence over XFF regardless of the count. IPv4 and IPv6 are supported.

`Params.TrustedIPs` now uses this same configured address resolver, including
custom header names, IPv6, XFF proxy count and the socket fallback. It no
longer separately trusts literal `X-Real-IP` or the leftmost XFF entry.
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
