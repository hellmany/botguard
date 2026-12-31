# botguard

Licensed under [MIT](LICENSE).

Adaptive bot protection for Go web servers. Tracks request rates across
several dimensions, classifies clients by User-Agent and ASN, then decides
whether to pass, challenge or block. Proof-of-work and checkbox challenges
let people through while botnets driving real browsers through residential
proxies get nothing but the challenge page — measured on live traffic:
165k botnet IPs solved 1 challenge out of 140k.

The core is plain `net/http`, so it works with the standard mux, chi,
gorilla and anything else built on `http.Handler`. Echo, Gin and Fiber have
adapters in their own modules, so a project pulls in only the framework it
uses.

```bash
go get github.com/hellmany/botguard           # core, net/http
go get github.com/hellmany/botguard/echo      # Echo v4 adapter
go get github.com/hellmany/botguard/gin       # Gin adapter
go get github.com/hellmany/botguard/fiber     # Fiber v2 adapter
```

## Requirements

For nginx deployments, see the [complete nginx setup and proxy example](docs/nginx.md).
We use [phuslu/nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint)
in production to capture TLS/HTTP2 fingerprints. Install its supported nginx/OpenSSL
build for JA3/JA4; stock nginx does not provide these variables. Botguard uses
JA4 for TLS scoring and falls back to HTTP headers when it is unavailable.
For country/ASN metadata, use
[ngx_http_geoip2_module](https://github.com/leev/ngx_http_geoip2_module) with MMDB
files such as [DB-IP's databases](https://db-ip.com/db/). For paid production
bases, we recommend [ViewIP.io](https://viewip.io/plans#offline); see the
[ViewIP Complete setup and proxy headers](docs/nginx.md#recommended-paid-databases-viewip).


- **Redis** — counters and challenge state. Required.
- **MySQL, PostgreSQL or SQLite** — fingerprint/User-Agent pair collection.
  Optional; the dialect is detected from the driver.
- **Frontend headers** — IP, JA4, ASN, network type. No mmdb lookups or
  runtime DNS. JA3/JA4 come from
  [nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint)
  (`$http_ssl_ja4`, `$http_ssl_ja3`); without them the guard falls back to
  an HTTP-header fingerprint.
- **No caching of `/__bg/`** — a caching proxy in front of the guard must not
  cache challenge pages or responses that set a clearance cookie. See
  [Frontend requirements](#frontend-requirements).

## Documentation

- [Configuration guide: complete JSON, overrides and recipes](docs/configuration.md)
- [HTTP headers, nginx and Cloudflare](docs/http-headers.md)
- [nginx setup: fingerprint module, GeoIP2, DB-IP and backend proxy](docs/nginx.md)
- [Copyable configuration file](botguard.example.json)
- [Parameter reference](#parameters-botguardparams)

## Setup

```go
p := botguard.DefaultParams()
p.Redis   = redisClient          // redis.UniversalClient
p.DB      = sqlDB                // *sql.DB, may be nil
p.Logger  = myLogger             // see "Logging"
p.LogPath = "/var/log/bg.log"    // same file your Logger writes to
p.Secret  = os.Getenv("BG_SECRET")
p.Enforce = false                // always start in monitor mode

botguard.InitStats(p)
g, err := botguard.New(p.Redis, botguard.NewConfig(p))
if err != nil {
    return err
}
```

### Optional JSON configuration file

See the [configuration guide](docs/configuration.md) for a complete example,
every supported JSON setting, override rules and operational recipes.
Header names are configurable through JSON `headers`, `Params.Headers` or
[`Config.Headers`](docs/http-headers.md), including User-Agent, JA4, country and ASN.

`LoadParamsFile` applies file settings over the application's existing parameters.
Priority is **file → application settings → module defaults**. Start the
application's parameters with `DefaultParams()` as before; explicit `false`,
`0` and empty strings in either layer keep their meaning.

Load the file **before** `InitStats` and `NewConfig` so the guard and statistics
page use the same settings:

```go
p := botguard.DefaultParams()
p.Redis, p.DB, p.Logger = redisClient, sqlDB, myLogger
p.Secret = os.Getenv("BG_SECRET")
p.Enforce = false // application setting; the file can override it

p, err := botguard.LoadParamsFile("/etc/myapp/botguard.conf", p)
if err != nil {
    return err
}
botguard.InitStats(p)
g, err := botguard.New(p.Redis, botguard.NewConfig(p))
if err != nil {
    return err
}
```

With no base argument, `LoadParamsFile(path)` starts from `DefaultParams()`.
An empty path, a missing file or an empty JSON object leaves the base unchanged.
Passing a base treats it as a complete `Params` value, rather than guessing
whether its zero values were intentional. Redis, DB, logger and callbacks
always come from the application and are preserved.

A partial file can be as small as:

```json
{
  "log_allowed": true,
  "limits": {"fp@host": 150},
  "http2_fingerprint": {"mode": "observe"}
}
```

Only `fp@host` changes in the limits map; other limits retain their values.
Lists (`rules`, `trusted_ips`, `hard_reasons`, `skip_paths`, HTTP/2 `profiles`,
etc.) replace the corresponding list; `[]` explicitly clears one. A nested
`http2_fingerprint` object preserves omitted mode/profiles and the application's
`Skip` callback. Rule fields are `match`, `name`, `action`, `bot_name`, `asns`,
`comment`; profile fields are `browser`, `min_major`, `max_major`,
`pseudo_header_orders`.

Settings use snake_case versions of the `Params` names: for example `block_ai`,
`cloudflare_header`, `stats_max_bytes`, `trusted_asn`, `rules_mode`,
`shared_score_dims`, `referer_mode`, `log_path`, `store_dsn`, `store_dialect`,
`stats_user`, `stats_password`, `base_difficulty`, `max_difficulty`, `behavior`
and `sample_rate`. `clearance_ttl`, `token_ttl` and `window` accept positive Go
duration strings such as `"1h"`, `"180s"` or `"1m"`, not numeric nanoseconds.
See [botguard.example.json](botguard.example.json) for a larger example; it
explicitly selects monitor mode.

Unknown fields, nulls, invalid values, unreadable files and files over 1 MiB
return an error; they do not silently select a weaker policy. Loading a file
does not open stores or alter a running guard by itself. Without a reload
interval, the file is read once at startup. No recompilation is needed after
the loader has been integrated.

#### Reload changed configuration files

To apply edits without restarting the application, add an interval to the file:

```json
{
  "config_reload_interval": "5s",
  "limits": {"fp": 500, "fp@host": 200}
}
```

`ConfigReloadInterval` is a `time.Duration`; omitted/zero disables watching.
It can also be set in the application's base parameters before `LoadParamsFile`:

```go
p.ConfigReloadInterval = 5 * time.Second
p, err := botguard.LoadParamsFile("/etc/myapp/botguard.conf", p)
```

`New` starts the watcher automatically when the resolved interval is positive.
Each poll reads and hashes the bounded file; timestamps alone do not trigger
a reload. Identical contents do nothing, including after a file is touched.
Both ordinary edits and atomic file replacement are supported.

A changed valid file is merged with the **original application base**, not with
the previous file's values. Removing an override therefore restores the base
value. The complete configuration is validated before it becomes active;
in-flight requests keep their old snapshot, and new requests use the new one.
Invalid/unreadable files or a file disappearing after startup leave the last
working configuration active. Repeated identical bad contents/errors are not
logged on every poll. Events are `config_reloaded` and `config_reload_failed`.

Changing only policy keeps Redis counters and the fingerprint store. Existing
clearance cookies and issued challenge tokens remain valid when the secret
and their relevant settings stay the same. Changing the secret deliberately
invalidates signatures. Database connections, logger and callbacks are still
provided by the application; changing `log_path` changes the statistics source,
not the destination of an already-created application logger.

Changing the interval takes effect after a successful reload. Setting `"0s"`
stops the watcher; enabling it again requires an application restart. A missing
file at startup still uses the base unchanged: if the base enables watching,
the watcher picks up a file created later. Otherwise no background watcher is
started. Call `g.Close()` during shutdown to stop watching, finish retired
requests and flush stores.

Use the handlers from `g.Routes()` / `g.RegisterMux()` or the framework adapters:
their existing registrations follow reloads, including current stats credentials.
A watched guard starting in `Disabled` registers dormant endpoints returning
404, so it can be enabled later without rebuilding the router. A guard without
watching keeps the existing behavior: no guard endpoints in `Disabled` mode.
Package-level `botguard.StatsHTTP` uses the legacy `InitStats` settings;
custom integrations needing reloads should register `g.StatsHTTP` instead.

Then wire the guard into your server — pick your framework:

### net/http, chi, gorilla — anything http.Handler

```go
mux := http.NewServeMux()
g.RegisterMux(mux)               // /__bg/* endpoints: verify, test pages, stats
mux.Handle("/", app)
http.ListenAndServe(":8080", g.HTTPMiddleware(mux))
```

With chi or gorilla the middleware is `r.Use(g.HTTPMiddleware)` and the
endpoints come from `g.Routes()`:

```go
for _, rt := range g.Routes() {
    r.Method(rt.Method, rt.Path, rt.Handler)   // chi
}
```

The verdict for the current request is `botguard.VerdictFromRequest(r)`.

### Echo v4

```go
import bgecho "github.com/hellmany/botguard/echo"

bgecho.Register(g, e)            // middleware + every /__bg/* endpoint
v, ok := bgecho.VerdictFrom(c)   // inside a handler
```

### Gin

```go
import bggin "github.com/hellmany/botguard/gin"

bggin.Register(g, r)             // r is *gin.Engine or a group
v, ok := bggin.VerdictFrom(c)
```

### Fiber v2

```go
import bgfiber "github.com/hellmany/botguard/fiber"

bgfiber.Register(g, app)         // via fiber's net/http adaptor
```

Every adapter is a thin wrapper over `HTTPMiddleware` and `Routes()`, so a
framework that is not listed needs about twenty lines — see `gin/gin.go`
for the pattern, including how to keep the framework's response-writer
bookkeeping intact when the core wraps the writer.

## Client classification in context

The middleware attaches a `Verdict` to each request, including in
`Disabled: true` / `ModeOff` and on skipped paths. The framework adapters
also install this passive middleware when protection is disabled; challenge
and statistics endpoints remain unregistered.

Read it with `botguard.VerdictFromRequest(r)`, `bgecho.VerdictFrom(c)`,
`bggin.VerdictFrom(c)` or `bgfiber.VerdictFrom(c)`. For example, inside an
Echo handler:

```go
v, ok := bgecho.VerdictFrom(c)
if ok {
    c.Logger().Infof("ip=%s is_bot=%t ua_kind=%s reason=%s score=%.2f",
        v.Signals.IPStr, v.IsBot, v.Signals.UAKind, v.Reason, v.Score)
}
```

`IsBot` uses the existing UA classification: known bots, SEO scrapers,
tools, unknown declared bots, AI crawlers and behavioral clients (social
previews and Headless Chrome) set it to `true`, even when they are allowed.
Browser and empty UAs set it to `false`. A `false` value means automation
was not recognized, not that a human was verified. This is classification
of the current request, not a permanent reputation flag for its IP.

Protection decisions remain separate: a browser can receive a challenge
because of its rate, a shared fingerprint or a hosting network without
`IsBot` becoming `true`. Inspect `Decision`, `Reason`, `Score` and
`BehaviorHits` for those signals.

| Mode | Context data | Effect on requests |
|---|---|---|
| `Disabled: true` / `ModeOff` | `IsBot`, `Signals`; `Decision: Allow`, `Reason: "disabled"`, zero score, no rates or behavior history | No Redis, database, logging, guard headers or cookies; response passes through |
| `Enforce: false`, `Disabled: false` / `ModeMonitor` | Full evaluation, including rate/behavior scores and the decision that protection would apply; `Enforced: false` | Counts and logs, but does not block or show challenges; guard headers/cookies may be set |
| `Enforce: true`, `Disabled: false` / `ModeEnforce` | Full evaluation; `Enforced: true` | Applies the verdict |

Skipped requests receive the same passive data as ModeOff, with
`Reason: "skipped"` and `Enforced: false`. Passive classification needs no
Redis connection, but constructing the guard still requires a valid
configuration, including a secret of at least 16 bytes. Middleware must be
installed for the handler to find the verdict. If you need behavioral bot
signals without enforcement, use monitor mode rather than ModeOff.

## HTTP/2 pseudo-header-order checks

Botguard can compare a browser's claimed identity with the pseudo-header order
captured by the trusted nginx frontend. This checks only HTTP/2 pseudo-headers,
not the order of ordinary headers such as `Accept` and `User-Agent`.
Go's `http.Header` is a map and cannot recover the original wire order.

If nginx already has [nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint),
forward its existing variable in each proxy location that sends requests to Go:

```nginx
proxy_set_header X-Fingerprint $http2_fingerprint;
```

Use a single `$` in an nginx configuration. `$$` is only appropriate when an
outer template system, such as Docker Compose, must escape the dollar sign.
Do not add this directive to nginx builds that lack the module/variable.
The fingerprint has four components, for example
`1:65536;2:0;4:6291456|15663105|0|m,a,s,p`. The final component contains the
order: `m` = method, `a` = authority, `s` = scheme, `p` = path. Changes in
SETTINGS, window or priority values alone are not mismatches.

```go
p := botguard.DefaultParams()
p.HTTP2Fingerprint.Mode = botguard.HTTP2FingerprintObserve // default
// Choose one to make a mismatch request a check:
// p.HTTP2Fingerprint.Mode = botguard.HTTP2FingerprintChallenge
// p.HTTP2Fingerprint.Mode = botguard.HTTP2FingerprintCheckbox
// Or turn this signal off:
// p.HTTP2Fingerprint.Mode = botguard.HTTP2FingerprintOff
```

The global mode still applies: `Enforce: false` records the decision without
showing a challenge; `Disabled: true` and skipped paths expose passive context
data without stores, logs or enforcement. In observe mode a mismatch is logged
even with `LogAllowed: false`, but does not change the decision or score.

**Cloudflare requests are excluded.** By default, a nonempty `CF-Ray` marks
them as Cloudflare traffic: the fingerprint at the origin describes the
Cloudflare-to-origin connection, not the visitor's browser. When nginx already
computes a trusted flag, configure its forwarded header instead:

```go
p.CloudflareHeader = "X-From-Cloudflare" // frontend writes 1 or 0
```

Empty, `-`, `0`, `false` and `off` mean false; other nonempty values mean true.
With the lower-level `Config` API these header names are
`cfg.Headers.HTTP2Fingerprint` (default `X-Fingerprint`) and
`cfg.Headers.Cloudflare` (default `CF-Ray`). These headers must be generated or
sanitized at a trusted frontend, and the backend must not accept spoofed
client values. In particular, a client-supplied CF marker must not be allowed
to disable the check. `p.HTTP2Fingerprint.Skip` can exclude other known
intermediaries using the application's own trusted routing information.

The initial observe profiles are Chrome (`m,a,s,p`) and Firefox (`m,p,a,s`),
based on the browser implementations:
[Chromium](https://chromium.googlesource.com/chromium/src/net/+/refs/heads/main/spdy/spdy_http_utils.cc),
[Firefox](https://github.com/mozilla-firefox/firefox/blob/main/netwerk/protocol/http/Http2Compression.cpp).
They are starting profiles, not a universal browser identity check. Before
enforcement, verify captures from your real clients and restrict version
ranges or add accepted orders as needed:

```go
// Example range: replace with the versions verified in your own captures.
p.HTTP2Fingerprint.Profiles = []botguard.HTTP2BrowserProfile{
    {Browser: "Chrome", MinMajor: 130, MaxMajor: 131,
        PseudoHeaderOrders: []string{"m,a,s,p"}},
}
```

Zero version bounds are open; the first matching profile wins. Safari, iOS
wrappers, unconfigured browsers, versions outside configured ranges, bots,
CONNECT and WebSocket upgrade requests are not compared. Missing, malformed,
duplicate or oversized metadata is unavailable evidence, never a mismatch.
HTTP/1 and HTTP/3 requests normally have no HTTP/2 fingerprint and are not
penalized. The backend's `r.Proto` is not used to guess the visitor's protocol.

Read `v.HTTP2Fingerprint.Checked`, `.Mismatch`, `.Status`, `.Browser`,
`.MajorVersion` and `.PseudoHeaderOrder` from the existing verdict context.
`v.Signals.HTTP2Fingerprint` contains the captured value and
`v.Signals.FromCloudflare` contains the frontend's CF indicator. Log fields
`http2_status`, `http2_mismatch`, `http2_browser`, `http2_order` and
`from_cloudflare` explain the observation. `Status` distinguishes `match`,
`mismatch`, `missing`, `invalid`, `cloudflare`, `unsupported_browser`,
`unsupported_version`, `skipped` and `off`.

A mismatch does not set `IsBot`, create IP reputation or add rate score. When
enabled, it requests a challenge with reason `http2_header_order_mismatch`.
It never blocks by itself, does not revoke a clearance, and cannot downgrade
an existing block or higher CAPTCHA stage. The ordinary rate and hosting
policies still apply independently, as does Redis fail-open behavior.

---

## Parameters (`botguard.Params`)

### Input header names (`Headers`)

Every signal header is configurable through `Params.Headers` or the file's
`headers` object (v0.1.10+). Omitted fields keep their defaults; empty strings
disable reading the named field. These settings follow config reloads.

```json
{
  "headers": {
    "user_agent": "User-Agent",
    "ja4": "X-JA4",
    "country": "X-COUNTRYCODE",
    "asn": "X-ASN",
    "asn_org": "X-Organization",
    "ip": "X-Real-IP",
    "http2_fingerprint": "X-Fingerprint"
  }
}
```

See the [complete header mapping](docs/http-headers.md) and
[nginx backend proxy example](examples/nginx.conf).

### Required

| Parameter | Purpose |
|---|---|
| `Redis` | rate counters and challenge state. Without it the guard fails open and passes everyone |
| `Secret` | HMAC key for tokens and cookies. At least 16 bytes. Changing it invalidates all issued clearances |
| `LogPath` | file the stats page reads verdicts from. Must match where your `Logger` writes |

### Mode

| Parameter | Default | Purpose |
|---|---|---|
| `Disabled` | `false` | switch off protection, counters, Redis, statistics and endpoints. The middleware still puts passive UA classification (`Verdict.IsBot`, `Verdict.Signals`) in the context, without changing the response. Wins over `Enforce`. See [Client classification in context](#client-classification-in-context) |
| `Enforce` | `true` | `false` counts and logs without touching anyone. **Start here**: a week of monitoring reveals who the system would have hit by mistake |
| `LogAllowed` | `false` | also log visitors that pass. Off by default: an allow is the common case and the log grows by tens of gigabytes. Turn it on to see who holds a clearance — a passing visitor is otherwise absent from the log, which makes a working clearance look broken |
| `LogAllowedSampleRate` | `0` | log a random share of evaluated allows when `LogAllowed` is false, e.g. `0.05` for 5%. Decisions/challenges are unchanged; challenges, blocks and HTTP/2 mismatches are logged without sampling |
| `ConfigReloadInterval` | `0` | poll the file supplied to `LoadParamsFile`, applying only changed valid contents; JSON: `"config_reload_interval": "5s"`. Zero disables watching |
| `RefererMode` | `"inject"` | how the recovered traffic source reaches client-side analytics: `"inject"` shims `document.referrer` in the first HTML page after a pass, `"param"` redirects once adding the source as a query parameter, `"both"` does both, `"off"` restores only the `Referer` header. See [Referrer preservation](#referrer-preservation) |
| `RefererParam` | `"bg_ref"` | query parameter name for `RefererMode: "param"` |
| `BlockAI` | `false` | block AI crawlers (GPTBot, ClaudeBot, Bytespider). A product decision: allowing them may get you cited in assistant answers, blocking saves bandwidth |

### Scoring thresholds

Score is `rate / limit` per dimension, the maximum wins. Behavioural rules
add on top.

| Parameter | Default | Purpose |
|---|---|---|
| `ChallengeAt` | `1.0` | over the limit — serve proof-of-work (~0.1 s, unnoticeable) |
| `CheckboxAt` | `6.0` | six times over — checkbox with environment checks |
| `CaptchaAt` | `0` (off) | character-entry captcha. Zero disables the stage |
| `BlockAt` | `20.0` | twenty times over — 403. Deliberately high: a single IP may be an office or a mobile carrier |
| `TrackingCookie` | empty (off) | name of a cookie set for every visitor on first contact — the challenge 503 included — with a random per-browser id. The guard itself never reads it; its purpose is the frontend log: the id is also mirrored into the `X-BG-Trk` response header on every backend response, the `/__bg/*` verify endpoints included, so log `bg:$upstream_http_x_bg_trk` in nginx — unlike the request cookie, the header is present already on the very first 503, so even a visitor who left right after the challenge is linkable. See [Following one visitor](#following-one-visitor) |
| `SharedScoreDims` | `fp@host`, `fp`, `asn_fp@host`, `asn` | dimensions whose key covers many unrelated clients. They challenge but **never block, never revoke a clearance and never raise the proof-of-work difficulty or the challenge stage**: a botnet driving real Chrome through residential proxies carries the JA4 of every genuine Chrome user on the site, so both a block and a maximum-difficulty proof by that key hit people. Measured on live traffic: 165k botnet IPs solved 1 challenge out of 140k — the base challenge alone separates them |
| `HardReasons` | `fp@host`, `fp`, `asn_fp@host` | reasons that trigger the checkbox **regardless of score**. Needed for distributed networks: a client spread over thousands of IPs produces a low ratio and would otherwise keep getting cheap proof-of-work |

### Dimension limits (`Limits`)

Requests per `Window` (one minute by default) per key. This is the first
thing to tune for your traffic.

| Dimension | Default | Key | Catches |
|---|---|---|---|
| `ip_ua` | 200 | IP + UA hash | one client globally |
| `ip` | 400 | IP | everyone behind one address |
| `subnet` | 2500 | /24 or /64 | whole subnet |
| `ip_ua@host` | 120 | host + IP + UA | one client on one site |
| `ip@host` | 250 | host + IP | address on one site |
| `subnet@host` | 1500 | host + subnet | subnet on one site |
| `fp@host` | 200 | host + JA4 | **botnets and proxy networks**: thousands of IPs, one TLS stack |
| `fp` | 2000 | JA4 | the same, summed over every host: a botnet spread across a hundred sites stays under `fp@host` on each and adds up here |
| `asn_fp@host` | 900 | host + ASN + JA4 | distributed scraping from one datacenter |
| `asn` | 5000 | ASN | entire datacenter (hosting only) |

```go
p.Limits["fp@host"] = 400   // loosen
p.Limits["ip_ua@host"] = 80 // tighten
```

Dimensions you omit keep their defaults.

**How to pick values.** Look at the per-IP request distribution in your
logs: the p99.9 of a real user is your baseline, set the limit above it.
For `fp@host` look at the second most common fingerprint — the first one
is usually the botnet — and set the limit two or three times above it.

### Challenge

| Parameter | Default | Purpose |
|---|---|---|
| `BaseDifficulty` | `15` | leading zero bits in SHA-256. Each bit doubles the work. 15 ≈ 0.1 s on desktop, ~0.5 s on a phone |
| `MaxDifficulty` | `17` | ceiling. Above 20 weak phones take minutes and visitors close the tab |
| `TokenTTL` | `180s` | token lifetime. Too short and a slow device misses the window, then loops |
| `ClearanceTTL` | `1h` | how long a pass lasts after a solve. Too short and people re-solve constantly |

A pass is revoked only when the visitor burns through it themselves
(`cleared_abuse`), never on an ordinary challenge. Dropping it on every
challenge would trap people behind shared exits: VPN and Tor users share an IP
and a JA4, so a neighbour's traffic keeps the score high, every solve would be
undone and they would loop forever. Scrapers stay filtered because they never
solve the challenge in the first place.

### Network and trust

| Parameter | Default | Purpose |
|---|---|---|
| `TrustedASN` | `13335` (Cloudflare) | networks where "datacenter" means real people: WARP, iCloud Private Relay. Treated as residential, exempt from hosting penalties |
| `SkipPaths` | `/healthz`, `/metrics`, `/__bg/` | URL prefixes the guard leaves alone; yours are added to the defaults. Skipped requests are neither counted nor logged |
| `SkipFunc` | `nil` | the same as a function of the request — by host, extension, method, anything. Combined with `TrustedIPs`: either one skips |
| `TrustedIPs` | `127.0.0.1`, `::1` | your own addresses — monitoring, internal services. Bypass the guard entirely. Prefixes work: `"10.0."` covers the subnet |
| `ContactHTML` | empty | contact link on the denial page: `<a href="mailto:abuse@example.com">…</a>`. Empty hides the block. Worth filling in: someone blocked by mistake needs a way to reach you |
| `Window` | `1m` | rate counter window. If you change it, revisit `Limits` — they are per window |

### Custom bot rules

The built-in maps cover the common case, but every project has its own
specifics: a partner crawler to allow, internal monitoring, or a scraper
that targets you in particular. Rules from `Rules` are checked **first**
and override everything else.

```go
p.RulesMode = botguard.RulesAppend
p.Rules = []botguard.Rule{
    {Name: "AhrefsBot", Action: botguard.RuleAllow, Comment: "allowed here"},
    {Match: "BadScraper", Action: botguard.RuleBlock},
    {Match: "our-monitoring", Action: botguard.RuleAllow},
    {Name: "PartnerBot", Action: botguard.RuleKnownBot, ASNs: []uint32{64512}},
}
```

**Two modes:**

| Mode | Behaviour |
|---|---|
| `RulesAppend` | rules **extend** the built-in maps: anything not matched falls through to the standard lists. The usual choice |
| `RulesOverride` | rules **replace** the maps entirely: anything not matched goes through rate limiting only. For projects with their own policy |

**Matching:** by `Name` (exact name from the UA parser — `Googlebot`,
`AhrefsBot`) or by `Match` (case-insensitive UA substring). The first
matching rule wins, so order matters.

**Actions:**

| Action | Effect |
|---|---|
| `RuleAllow` | pass, skipping the score (statistics still recorded) |
| `RuleBlock` | 403 |
| `RuleChallenge` | challenge (proof-of-work or checkbox, by score) |
| `RuleKnownBot` | verify ASN: own network passes, foreign one is an impostor. Networks go in `ASNs` |
| `RuleScore` | normal path through rates and behaviour |

### Stats password

The page exposes visitor IPs and User-Agents, so lock it down on a public
domain:

```go
p.StatsUser = "admin"
p.StatsPassword = os.Getenv("BG_STATS_PASSWORD")
```

Basic auth on `/__bg/stats` and `/__bg/stats/reset`. Empty means open.
Comparison is constant-time, so the password cannot be guessed by timing.

### Statistics storage

| Parameter | Default | Purpose |
|---|---|---|
| `DB` | `nil` | connection for the fingerprint table, created on startup when missing. `nil` disables the store, the guard runs on Redis alone |
| `StoreDSN` | — | table name, e.g. `ja4.bg_fingerprints`. May be shared across projects |
| `StatsMaxBytes` | `2 GB` | how much of the log tail the stats page reads. A small cap silently shortens the period: with `LogAllowed` on the log gains hundreds of thousands of records an hour, and asking for an hour can return fourteen minutes. Raise it if the page warns about truncation — slower beats wrong |
| `SampleRate` | `1.0` | fraction of requests recorded. On heavy traffic 0.05–0.1 is plenty: the pairs matter, not exact counts |
| `Behavior` | `true` | behavioural layer (rhythm, catalogue crawling). Costs a second Redis call per request; disable if resources are tight |

---

## Logging

The package is not tied to any logging library — it needs a two-method
interface:

```go
type Logger interface {
    Info(msg string, keysAndValues ...any)
    Error(msg string, keysAndValues ...any)
}
```

Three lines on top of zap's SugaredLogger or slog:

```go
type myLog struct{ l *zap.SugaredLogger }
func (m myLog) Info(msg string, kv ...any)  { m.l.Infow(msg, kv...) }
func (m myLog) Error(msg string, kv ...any) { m.l.Errorw(msg, kv...) }
```

`botguard.StdLogger` wraps the standard `log` package if you have nothing
else. `Logger: nil` disables logging, but that also disables the stats
page — it reads the same file.

Verdict records include `path` (without the query string), `fingerprint`,
`fingerprint_kind` (`ja4` or `http`), `http_fingerprint`, `from_cloudflare` and
`enforced`, alongside the decision, reason, score, UA and clearance status.
The legacy `ja4` field still contains the selected fingerprint, including an
HTTP fallback hash; use `fingerprint_kind` to distinguish them.

Behind Cloudflare, an HTTP fallback fingerprint is available even when visitor
JA4 is not forwarded. It hashes the origin request's headers, including the
full UA; changing those headers can split a scraper across multiple counters.
It is a grouping signal, not proof of a human or of automation. For diagnostic
captures, `"log_allowed_sample_rate": 0.05` records 5% of evaluated allows;
`"log_allowed": true` records all of them. These records include the fingerprint
and reason, including `store_error_fail_open`. `log_sample_rate` records the
sampling probability (1 for unsampled records). Sampled allow counts are not
total traffic counts and should not be compared directly to unsampled challenge
counts as a challenge percentage. Disabled and skipped requests remain unlogged.
These flags do not change protection decisions or enable a missing Logger.

---

## Bot policy

Classification builds on `mileusna/useragent` (normalised names) and
`x-way/crawlerdetect` (curated pattern lists).

| Category | Treatment |
|---|---|
| Known search engines | ASN check: own network passes, foreign one gets challenged as an impostor |
| SEO scrapers | blocked (Ahrefs, Semrush, MJ12, DotBot, DataForSeo) |
| Tools | challenged (curl, wget, python, scrapy) |
| AI crawlers | controlled by `BlockAI` |
| Social preview bots without their own ASN | judged by behaviour, not by name (Discord, Slack, Facebook) |
| Apps that look like bots | passed (baiduboxapp, YandexSmartCamera, Yandex Browser) |

**A warning about search engine ASNs.** A company's ASN is not its
crawler's ASN. Verified on live traffic: Baidu comes through China Unicom
(AS4837), Yandex through Direct Cursus (AS212066), Sogou through CHINANET
(AS146966). Expect to extend the map from your logs, and check reverse DNS
before treating a bot as an impostor.

---

## Endpoints

| Path | Purpose |
|---|---|
| `/__bg/stats` | statistics (`?h=3` for three hours, `?format=json`) |
| `/__bg/stats/reset` | clear the log, POST |
| `/__bg/verify` | proof-of-work submission |
| `/__bg/checkbox` | checkbox result submission |
| `/__bg/captcha` | captcha answer submission |
| `/__bg/test-challenge` | preview the proof-of-work page |
| `/__bg/test-checkbox` | preview the checkbox page |
| `/__bg/test-captcha` | preview the captcha page |

All of them are in `SkipPaths`, so the guard does not count its own pages.
They are registered by `RegisterMux` / the adapters' `Register`; `Routes()`
lists them for a router that is not covered.

---

## Following one visitor

With `TrackingCookie` set and `bg:$upstream_http_x_bg_trk` in the nginx
`log_format`, one browser's requests line up by id instead of being merged by
a shared IP. `grep bg:<id>` over the access log reads as a fate:

```
503 bg:X                          the challenge — and nothing more:
                                  fetched the HTML, never ran the JS — a bot
503 bg:X → verify 200 bg:X → 200  solved and browsing — a person
503 bg:X → verify 200 bg:X → 503  solved but challenged again — an anomaly
                                  worth reporting
```

The id is a random opaque value: issued on first contact (the challenge 503
included), held for 30 days, never re-issued while the browser keeps it, and
never used in any decision. Static files served from the frontend cache carry
`bg:-` — the header only exists on responses that came from the backend.

---

## Frontend requirements

The guard sets cookies and serves per-visitor challenge pages, so a caching
proxy in front of it must leave those requests alone. Without this a visitor
can receive someone else's challenge token, or a cached page stripped of its
`Set-Cookie`, and end up solving the challenge over and over.

Exclude `/__bg/` from the cache entirely, and never cache a response carrying
a clearance cookie. In nginx:

```nginx
map $uri $bg_nocache {
    ~__bg   1;
    default 0;
}

proxy_cache_bypass $bg_nocache;
proxy_no_cache     $bg_nocache;
```

Two more things to check on the frontend:

- **`proxy_cache_key` must include everything that varies the response.** A
  key of `$uri` alone lets one cached page serve every visitor, and on a
  multi-site frontend it also merges different hosts into one entry.
- **`proxy_cache_use_stale` must not list `http_503`.** The challenge is
  served with 503, so a proxy told to reuse stale content on 503 will hand
  out an old page instead of the challenge.

Verify with the cache status in the access log: requests to `/__bg/` should
never show `HIT`, and challenge responses should always be `MISS` or `BYPASS`.

The guard also needs the visitor's real address and protocol, so forward
`X-Forwarded-For` and `X-Forwarded-Proto` — the latter decides whether the
clearance cookie is marked `Secure`.

---

## Referrer preservation

The challenge is served on the requested URL and the visitor leaves it with
`location.reload()`. Per the HTML spec a reload sends the current page as the
referrer, so a visit from a search engine would reach the application marked
as internal and analytics would count it as direct traffic.

The guard stashes the original referrer in a short-lived `bg_ref` cookie
before showing a challenge and restores the `Referer` header once the visitor
is through, so Matomo and your own code see the real source. The referrer is
stashed exactly as it arrived — external, internal or absent — because every
kind is distorted by the reload: a search visit turns into an internal hit and
a direct visit into a self-referral. Only the first challenged request is
stashed (later rounds carry our own page), the cookie is cleared after a
single use, and its value is validated before it goes back into the header.

Two consumers see the source, through two different mechanisms and with no
application changes:

- **Server code** reads the usual `Referer` header — the guard rewrites it on
  the request before handing it to the application, in every mode.
- **Client-side analytics** (Matomo and the like) read `document.referrer`,
  which no header can fix: the real page never loaded on the first visit, so
  no script had a chance to record the source, and after the challenge the
  browser reports our own URL. How the source reaches the client side is
  selected by `RefererMode`:

| `RefererMode` | Behaviour |
|---|---|
| `"inject"` (default) | a one-line `document.referrer` shim is injected right after `<head>` of the first HTML page after a pass, before any analytics script runs. Only plain 200 HTML responses are touched; anything compressed, non-HTML or without a `<head>` in the first chunk passes through untouched |
| `"param"` | the first request after a pass is redirected once to the same URL with the source appended as a query parameter (`RefererParam`, default `bg_ref`). Nothing is injected, but the page URL changes — mind canonical URLs and caches |
| `"both"` | the redirect adds the parameter and the landing page gets the shim as well |
| `"off"` | only the header. Client-side analytics keep seeing the challenge page as the referrer |

Matomo itself has no native query parameter for the raw referrer (campaign
parameters like `mtm_source` exist but describe campaigns, and
`setReferrerUrl` needs tracking-code changes), which is why the shim is the
default.

The `Secure` flag follows the connection: it is set on HTTPS (including behind
a proxy that sends `X-Forwarded-Proto`) and omitted on plain HTTP, where it
would make the browser drop the cookie.

---

## Running without JA4

If the frontend does not set `X-JA4` (or sends `-`, as happens behind
Cloudflare), the fingerprint falls back to HTTP headers: `Accept`,
`Sec-Ch-Ua`, `Sec-Fetch-*` and the protocol version. It is weaker — header
spoofing defeats it — but fingerprint dimensions keep working.

---

## Database

The fingerprint store works on **MySQL**, **PostgreSQL** and **SQLite**.
The dialect is detected from the driver behind `*sql.DB` (pgx and pq are
Postgres, mattn and modernc are SQLite, anything else is MySQL) and can be
forced with `StoreDialect`:

```go
p.DB           = pgxPool       // *sql.DB from database/sql
p.StoreDSN     = "bg_fingerprints"
p.StoreDialect = "postgres"    // "mysql" | "postgres" | "sqlite"; empty = detect
```

The table is created on startup when it is missing: the guard probes it
with a `SELECT`, runs the DDL for the dialect if that fails, then reads it
back to confirm the table is really usable — a `CREATE` can succeed while
`SELECT` still fails on insufficient rights or a stale schema cache.

If it cannot be created either — no rights, a database that is down, a name
that collides with something else — the fingerprint store is switched off
and the reason is reported through `OnError`. The guard keeps working on
Redis alone. Statistics are worth losing; the guard failing over them is not.

The DDL follows the configured table name, so a schema-qualified name such
as `ja4.bg_fingerprints` works on MySQL and Postgres. `SchemaSQL` holds the
MySQL DDL, `SchemaFor(dialect, table)` returns the statements for any
dialect. Writes are batched upserts (`ON DUPLICATE KEY UPDATE` on MySQL,
`ON CONFLICT DO UPDATE` elsewhere) with the counters adding up.

---

## Rollout

1. `Enforce: false` — monitor for a week.
2. Watch `/__bg/stats`: the "blocked UA" and "failed by stage" cards expose
   false positives. A real browser under block means the maps need work.
3. Tune `Limits` for your traffic.
4. `Enforce: true`.

Fixing the maps is cheaper before they start hitting real visitors.
