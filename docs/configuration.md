# Configuration guide

Botguard has three configuration layers:

1. `DefaultParams()` supplies the module defaults.
2. Your Go application changes `Params` and supplies Redis, optional SQL, logger and callbacks.
3. `LoadParamsFile(path, p)` overlays the fields present in an optional JSON file.

The filename extension is arbitrary: `botguard.conf` contains JSON. Comments,
trailing commas, unknown fields and `null` values are rejected. The maximum
file size is 1 MiB. Environment variables inside JSON are not expanded.

See the [complete configuration example](../botguard.example.json). It selects
**monitor mode**, enables polling every five seconds and samples 5% of allows.
It is an example, not a promise that its limits suit your traffic. Replace its
stats credentials and log path before use. `secret` is deliberately omitted;
provide your real secret through the application.

## Connect the file to your application

This initialization function uses an application-owned Redis client. Import
`github.com/hellmany/botguard` and `github.com/redis/go-redis/v9` alongside the
standard library packages used below.

```go
func newGuard(client redis.UniversalClient) (*botguard.Guard, error) {
    p := botguard.DefaultParams()
    p.Redis = client
    p.Secret = os.Getenv("BG_SECRET") // at least 16 bytes; keep stable
    p.Enforce = false
    p.ConfigReloadInterval = 5 * time.Second
    // Set p.DB, p.Logger and p.LogPath here if your app uses them.

    p, err := botguard.LoadParamsFile("/etc/myapp/botguard.conf", p)
    if err != nil {
        return nil, err
    }
    botguard.InitStats(p)
    cfg := botguard.NewConfig(p)
    // Optional lower-level settings, including cfg.Headers, go here.
    return botguard.New(p.Redis, cfg)
}
```

Register `g.RegisterMux(mux)` and wrap the application with
`g.HTTPMiddleware(mux)`; call `g.Close()` during shutdown. Framework adapters
are described in the [README](../README.md#setup).

An absent file or an empty path leaves application settings unchanged.
`LoadParamsFile(path)` without a base uses `DefaultParams()`. A supplied base
is treated as complete: `Params{}` is not automatically filled with defaults.
An existing empty file is invalid JSON; use `{}` for an empty override.
Errors in an existing startup file are returned to the caller.

## How overrides merge

| Input | Result |
|---|---|
| Field omitted | Keep the application's value |
| Explicit `false`, `0`, `""` | Override the application, if valid for that field |
| `limits` | Merge by dimension; omitted dimensions keep their base values |
| `limits: {}` | No changes; does not remove existing limits |
| Lists such as `rules`, `trusted_ips`, `hard_reasons`, `shared_score_dims` | Replace the application list; `[]` clears it |
| `http2_fingerprint` | Merge omitted mode/profiles with the base; `profiles` replaces its list |
| `skip_paths` | Replace the application's extra prefixes; built-in `/healthz`, `/metrics`, `/__bg/` remain |
| Redis, SQL connection, logger, callback functions | Always supplied in Go; not JSON fields |

For example, with application limits `fp=2000` and `fp@host=200`, this file
changes only `fp@host`, switches enforcement off and removes forced checkbox
reasons:

```json
{
  "enforce": false,
  "limits": {"fp@host": 350},
  "hard_reasons": []
}
```

A successful reload always reapplies the file to the **original application
base**. Removing `fp@host` from the file restores the application value of 200,
not its last file value of 350. Set application defaults before calling the
loader; apply lower-level `Config` customizations after `NewConfig`.

## Supported JSON settings

Defaults below refer to `DefaultParams()` plus the normal `NewConfig` mapping.
An application can choose different base values.

| JSON field | Type / default | Meaning |
|---|---|---|
| `config_reload_interval` | duration, `"0s"` | Poll changed file contents; zero disables |
| `disabled` | bool, `false` | Passive classification only; takes precedence over enforcement |
| `enforce` | bool, `true` | False evaluates without applying blocks/challenges |
| `secret` | string, unset | HMAC secret, at least 16 bytes; normally supplied in Go |
| `window` | positive duration, `"1m"` | Counter window; limits are requests per window |
| `limits` | object | Per-dimension positive limits; see full example |
| `challenge_at` | number, `1` | Score threshold for proof-of-work |
| `checkbox_at` | number, `6` | Checkbox threshold; zero disables this stage |
| `captcha_at` | number, `0` | CAPTCHA threshold; zero disables this stage |
| `block_at` | number, `20` | Block threshold, greater than `challenge_at` |
| `hard_reasons` | string list | Reasons forcing a checkbox; defaults: `score:fp@host`, `score:fp`, `score:asn_fp@host` |
| `shared_score_dims` | string list | Shared dimensions challenge without blocking/revoking clearance; defaults: `fp@host`, `fp`, `asn_fp@host`, `asn` |
| `base_difficulty`, `max_difficulty` | integers, `15`, `17` | PoW bits; `1 <= base <= max <= 256` |
| `clearance_ttl`, `token_ttl` | durations, `"1h"`, `"3m"` | Clearance lifetime and issued token lifetime |
| `block_ai` | bool, `false` | Block recognized AI crawlers |
| `behavior` | bool, `true` | Enable behavioral evaluation |
| `trusted_asn` | integer list, `[13335]` | Exempt these networks from hosting penalties; does not bypass all checks |
| `trusted_ips` | string list, `["127.0.0.1", "::1"]` | Full skip for matching addresses; see header caveat below |
| `skip_paths` | string list, no extras | Additional path prefixes that bypass checks |
| `rules_mode` | `"append"` by effective default, or `"override"` | Extend or replace built-in UA classification |
| `rules` | object list, empty | Custom rules; first match wins |
| `headers` | object | Partial mapping of all signal headers; see [header guide](http-headers.md) |
| `cloudflare_header` | string, `"CF-Ray"` | Trusted header marking Cloudflare traffic |
| `http2_fingerprint` | object | `mode` and `profiles`; see below |
| `tracking_cookie` | string, empty | Optional per-browser tracking cookie name |
| `referer_mode` | `"inject"` effective default | `inject`, `param`, `both` or `off` |
| `referer_param` | string, `"bg_ref"` effective default | Query parameter for referrer restoration |
| `contact_html` | string, empty | Trusted application HTML on refusal pages |
| `log_allowed` | bool, `false` | Log every evaluated allow |
| `log_allowed_sample_rate` | number, `0` | Sample allows from 0 to 1 when full allow logging is off |
| `log_path` | string, empty | Existing application log file read by stats; does not create/configure a logger |
| `stats_max_bytes` | integer, `0` | Bytes of log tail to read; zero uses 2 GB |
| `stats_user`, `stats_password` | strings, empty | Basic Auth credentials for statistics; configure both |
| `store_dsn` | string, empty | Fingerprint SQL **table name**, optionally schema-qualified; not a connection URL |
| `store_dialect` | string, empty | Auto-detect, or `mysql`, `postgres`, `sqlite` |
| `sample_rate` | number, `1` | SQL fingerprint sampling, 0 to 1; independent of log sampling |

Durations are strings such as `"500ms"`, `"5s"`, `"1m"`, `"1h"`.
Only the reload interval accepts zero. A zero rate limit does not disable a
dimension: the file loader rejects nonpositive limits. Change dimensions in
Go if you need a different set of counters.

### Custom rules

```json
{
  "rules_mode": "append",
  "rules": [
    {"match": "partner-crawler", "action": "allow", "comment": "Our partner"},
    {"match": "unwanted-scraper", "action": "block"},
    {"match": "example-search-bot", "action": "known_bot", "bot_name": "ExampleSearch", "asns": [64512]}
  ]
}
```

Each rule accepts `match` (case-insensitive UA substring), `name` (exact parser
name), `action`, `bot_name`, `asns`, and `comment`. Supply `match` or `name`.
Actions are `allow`, `block`, `challenge`, `score`, and `known_bot`; omitted
means `score`. `known_bot` verifies the declared bot against its ASN list;
`allow` skips scoring but still records statistics. A UA allow rule accepts
spoofed names too. For a complete application bypass, including no counters
or logs, use `SkipFunc` instead of a classification rule.

`append` tries custom rules first, then built-in lists. `override` sends
unmatched clients to ordinary scoring rather than the built-in bot maps.

### HTTP/2 policy

```json
{
  "cloudflare_header": "X-From-Cloudflare",
  "http2_fingerprint": {
    "mode": "observe",
    "profiles": [
      {"browser": "Chrome", "min_major": 130, "max_major": 131,
       "pseudo_header_orders": ["m,a,s,p"]}
    ]
  }
}
```

Modes: `off`, `observe`, `challenge`, `checkbox`. The version range above is
an illustration: use versions/orders checked in your own captures. Zero
bounds are open, the first matching profile wins, and an empty profiles list
removes comparisons. Cloudflare requests are excluded because the origin
fingerprint belongs to Cloudflare's connection. See the
[HTTP/2 explanation](../README.md#http2-pseudo-header-order-checks) and
[header configuration](http-headers.md).

## Reload operation

Enable polling in the file or base Go settings. If the file may be absent at
startup, set the interval in Go so a watcher can discover its later creation.
A positive interval requires a source from `LoadParamsFile`.

- Content changes trigger validation and an atomic switch; touching a file alone does nothing.
- Invalid, unreadable or removed files retain the last active configuration.
- Removing an override restores its original application base value.
- Updating the interval takes effect after a successful reload. `"0s"` stops polling; restart to enable it again.
- Existing requests finish using their previous configuration.
- Changing the secret invalidates previous signatures; leave it stable for normal policy edits.
- Use guard-bound routes (`g.RegisterMux`, `g.Routes`, adapters, `g.StatsHTTP`) so routes and stats credentials follow reloads.

Observe `config_reloaded` / `config_reload_failed` in your application's logger.
Keep your previous file for rollback and replace the active file atomically
when possible. Header names in `headers` reload with the policy. Changes to Go callbacks
or connection objects require an application rebuild/restart.

## Common recipes

Monitor with limited log volume:

```json
{"enforce": false, "log_allowed": false, "log_allowed_sample_rate": 0.05}
```

Enable enforcement while leaving HTTP/2 comparisons in observation mode:

```json
{"enforce": true, "http2_fingerprint": {"mode": "observe"}}
```

Remove immediate checkbox escalation on shared fingerprints, retaining the
normal score thresholds and all rate limits:

```json
{"hard_reasons": []}
```

Disable protection but keep passive request classification in context:

```json
{"disabled": true}
```

A skipped/disabled request's `IsBot` is UA classification, not a verified
human or a permanent IP reputation. Monitor mode is needed for full scoring.

## Lower-level Go settings and callbacks

`Params` is the installation-facing API. `Config` exposes additional controls
that do not have JSON equivalents. Customize the result of `NewConfig(p)`;
constructing `DefaultConfig(secret)` directly uses a different, lower-level
setup and does not apply the `Params` classification integration for you.

```go
cfg := botguard.NewConfig(p)
cfg.KeyPrefix = "myapp:bg:" // isolate counters between applications
cfg.FailOpen = true        // pass requests if Redis is unavailable (default)
cfg.OnError = func(err error) {
    log.Printf("botguard error: %v", err)
}
cfg.OnVerdict = func(v botguard.Verdict) {
    // Export metrics here; called on evaluated requests.
}
cfg.OnChallengeResult = func(ok bool, reason string, s botguard.Signals) {
    log.Printf("challenge ip=%s ok=%t reason=%s", s.IPStr, ok, reason)
}
g, err := botguard.New(p.Redis, cfg)
```

Other advanced fields include `Dimensions` (custom rate keys), `Network`
(network factors), `Thresholds` (additional abuse thresholds), `Challenge`
(endpoint/template details), and `Store` (batching/worker settings). See the
Go definitions in [botguard.go](../botguard.go). Review these against the normal `Params` mapping
before changing them: policy reloads reconstruct Params-owned fields from
the file/base, while runtime hooks and selected lower-level options are kept.
Do not mutate a running guard's configuration; use the supported file reload
or create a new guard.
