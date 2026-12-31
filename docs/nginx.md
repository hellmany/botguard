# nginx: TLS fingerprints, GeoIP2 and a Go backend

Start with the [complete proxy configuration](../examples/nginx.conf). It
accepts HTTP and HTTPS and forwards to Go on `127.0.0.1:8080`. It has no
HTTP-to-HTTPS redirect and does not cache requests. Its default header names
match [botguard.example.json](../botguard.example.json).

## TLS fingerprint module

We use [phuslu/nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint)
in production for frontend fingerprint capture. For JA3/JA4 on nginx, install
it using the upstream build instructions and version support matrix: the
build requires matching nginx/OpenSSL patches, not just proxy directives.
Keep your existing nginx build options when preparing a replacement.

| Frontend variable | Forwarded header | Botguard use |
|---|---|---|
| `$http_ssl_ja4` | `X-JA4` | TLS fingerprint for scoring |
| `$http2_fingerprint` | `X-Fingerprint` | Optional browser pseudo-header-order observation/check |
| `$http_ssl_ja3` | `X-JA3` | Optional application logging; core does not read a separate JA3 signal |

Plain HTTP has no visitor TLS fingerprint. Without JA4 the guard uses its
HTTP-header fallback; missing HTTP/2 metadata is not a mismatch. A stock
nginx build cannot use those module variables. See the upstream project for
installation; this guide does not prescribe a universal binary build.

## GeoIP2 module

For nginx the module is
[leev/ngx_http_geoip2_module](https://github.com/leev/ngx_http_geoip2_module),
sometimes referred to as GeoIP2/mod_geoip2. It reads MMDB through libmaxminddb.
Use a package compatible with your nginx build, or build it against matching
nginx sources using upstream's dynamic/static module instructions. For a
dynamic installation, load `ngx_http_geoip2_module.so` in the main nginx
context once, before `http {}`. A static build needs no `load_module`.

The `geoip2` blocks in the complete example declare **every GeoIP variable**
used by its proxy directives. Declaring a `proxy_set_header` does not declare
the variable it references. `auto_reload 5m` checks for database replacements;
it is separate from Botguard's JSON reload interval.

## Recommended paid databases: ViewIP

For production deployments, we recommend buying offline databases from
[ViewIP.io](https://viewip.io/). See [offline plans](https://viewip.io/plans#offline)
and the provider's [integration documentation](https://viewip.io/docs).
Choose an offline MMDB license, not an online API subscription.

For this integration, **Complete** supplies country and network fields in one
file. **Network** supplies ASN and network metadata; pair it with the included
Country file when you need visitor country as well. The example below uses
Complete. Lite is a country-only starting point, not a source of all signals.

### Install and enable ViewIP Complete

Download the licensed `ViewIP-Complete.mmdb` through ViewIP's account/download
tools. Install it at `/var/lib/viewip/ViewIP-Complete.mmdb`, readable by nginx
workers. For Debian's `www-data` worker group, for example:

```bash
sudo install -d -o root -g www-data -m 0750 /var/lib/viewip
sudo install -o root -g www-data -m 0640 ViewIP-Complete.mmdb /var/lib/viewip/.complete.next
sudo mv /var/lib/viewip/.complete.next /var/lib/viewip/ViewIP-Complete.mmdb
```

Adjust the worker group for your installation. Replace the DB-IP `geoip2`
blocks in the [full proxy example](../examples/nginx.conf) with this block
inside `http {}` (also available as a [copyable snippet](../examples/nginx-viewip.conf)):

```nginx
geoip2 /var/lib/viewip/ViewIP-Complete.mmdb {
    auto_reload 5m;
    $bg_country source=$remote_addr country iso_code;
    $bg_asn source=$remote_addr traits autonomous_system_number;
    $bg_asn_org source=$remote_addr traits autonomous_system_organization;
    $bg_usage source=$remote_addr traits user_type;
    $bg_connection source=$remote_addr connection_hint;
}
```

In the existing proxy location, replace the corresponding header directives
(including the empty usage/connection headers) with:

```nginx
proxy_set_header X-COUNTRYCODE $bg_country;
proxy_set_header X-ASN $bg_asn;
proxy_set_header X-Organization $bg_asn_org;
proxy_set_header X-Usertype $bg_usage;
proxy_set_header X-Connectiontype $bg_connection;
```

Keep the real-IP, Host, protocol, User-Agent, JA4 and HTTP/2 directives from
the full example. The default Botguard `headers` mapping already matches
these names; no application change is needed. This is a replacement for the
DB-IP blocks, not an additional declaration of the same nginx variables.

Check the installed database's fields before running `nginx -t`:

```bash
mmdblookup --file /var/lib/viewip/ViewIP-Complete.mmdb --ip 4.175.0.1 country iso_code
mmdblookup --file /var/lib/viewip/ViewIP-Complete.mmdb --ip 4.175.0.1 traits autonomous_system_number
mmdblookup --file /var/lib/viewip/ViewIP-Complete.mmdb --ip 4.175.0.1 traits user_type
```

Field paths were checked against ViewIP's published configuration and Complete
sample. Missing values remain empty: for example, `connection_hint` is absent
for some addresses. Sample files cover only test addresses; use the licensed
full database for production. Replace updated files atomically, and follow the
provider's update and license instructions. With a CDN, restore the trusted
visitor address before lookup as described below.

## DB-IP MMDB files

Download the **MMDB** archives from:

- [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)
- [IP to ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite)

Decompress the downloads and install them at the stable paths used by the
example (the downloadable filenames contain a release date):

```text
/etc/nginx/geoip/dbip-country-lite.mmdb
/etc/nginx/geoip/dbip-asn-lite.mmdb
```

Give nginx workers read access. Verify the actual field paths before enabling:

```bash
mmdblookup --file /etc/nginx/geoip/dbip-country-lite.mmdb --ip 8.8.8.8 country iso_code
mmdblookup --file /etc/nginx/geoip/dbip-asn-lite.mmdb --ip 8.8.8.8 autonomous_system_number
mmdblookup --file /etc/nginx/geoip/dbip-asn-lite.mmdb --ip 8.8.8.8 autonomous_system_organization
```

The [country schema](https://db-ip.com/db/format/ip-to-country-lite/mmdb.html)
uses `country iso_code`; ASN supplies
`autonomous_system_number` and `autonomous_system_organization`. Country/ASN
Lite do not supply usage type or connection type. The example clears those
headers instead of inventing `hosting` values. If you have an additional
network-intelligence database, inspect its schema and wire those signals
separately. Hosting-specific checks need that extra evidence.

DB-IP publishes Lite updates monthly. Arrange database updates in your own
infrastructure. Its Lite data requires attribution under CC BY 4.0; follow
the provider's linked terms. Botguard's MIT license does not replace the
database's license.

## Proxying to the backend

The complete example forwards all routes, including `/__bg/`, through one
location so IP/protocol metadata stays consistent during challenge verification.
The key directives are:

```nginx
proxy_pass http://go_backend;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header User-Agent $http_user_agent;
proxy_set_header X-JA4 $http_ssl_ja4;
proxy_set_header X-Fingerprint $http2_fingerprint;
proxy_set_header X-ASN $bg_asn;
proxy_set_header X-Organization $bg_asn_org;
proxy_set_header X-COUNTRYCODE $bg_country;
```

Use a single `$` in nginx files. These directives overwrite corresponding
client headers. If you change header names in JSON, change their nginx
counterparts too. Restrict backend access to the trusted proxy.

For **Cloudflare or another CDN**, adapt the direct-origin example first:
restore the visitor IP using trusted peer networks, use that restored IP for
GeoIP lookups, preserve the visitor protocol, emit a verified Cloudflare flag,
and avoid treating the CDN's TLS fingerprint as the visitor's. See the
[Cloudflare section](http-headers.md#cloudflare-and-mixed-directcdn-traffic).
The unmodified example intentionally clears `CF-Ray` for direct connections.

## Validate before enabling

```bash
nginx -V
nginx -t -c /absolute/path/to/your/nginx.conf
```

`nginx -V` shows build options; `nginx -t` must succeed with your actual
modules, MMDBs and certificates before you reload. `unknown variable` means
a module/variable declaration is missing. `unknown directive geoip2` means
GeoIP2 is unavailable. A database-open failure means the file/path/permissions
need correction. These errors prevent nginx from loading the configuration.

After enabling, inspect Botguard logs for visitor `ip`, `asn`, `cc`,
`fingerprint_kind` and `http2_status`. Test a normal browser and a legitimate
crawler before switching from monitor mode to enforcement. Cache exclusions
remain required if you add caching later; see the
[cache guide](../README.md#frontend-requirements).
