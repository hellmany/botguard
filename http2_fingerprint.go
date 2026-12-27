package botguard

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/mileusna/useragent"
)

// HTTP2FingerprintMode controls what a browser/pseudo-header-order mismatch does.
// It never blocks a request or marks an IP as a bot by itself.
type HTTP2FingerprintMode string

const (
	HTTP2FingerprintOff       HTTP2FingerprintMode = "off"
	HTTP2FingerprintObserve   HTTP2FingerprintMode = "observe"
	HTTP2FingerprintChallenge HTTP2FingerprintMode = "challenge"
	HTTP2FingerprintCheckbox  HTTP2FingerprintMode = "checkbox"
)

// HTTP2BrowserProfile describes orders verified for a browser and version range.
// Browser is mileusna/useragent's name (e.g. "Chrome", "Firefox"). Zero version
// bounds are open. Prefer explicit bounds from your own captures for enforcement.
// Unknown browsers and versions are not mismatches. The first matching profile
// wins. These profiles apply to normal requests, not CONNECT/WebSocket handshakes.
type HTTP2BrowserProfile struct {
	Browser            string
	MinMajor, MaxMajor int
	PseudoHeaderOrders []string // e.g. "m,a,s,p"; m=method, a=authority, s=scheme, p=path
}

type HTTP2FingerprintConfig struct {
	Mode     HTTP2FingerprintMode
	Profiles []HTTP2BrowserProfile
	// Skip excludes other intermediaries or client types using installation-
	// specific knowledge. Cloudflare is also excluded via Headers.Cloudflare.
	Skip func(*http.Request) bool
}

// DefaultHTTP2FingerprintConfig observes only. Browser source-code orders are
// starting profiles, not a guarantee about every version, fork, OS or proxy.
// Safari/iOS, unknown browsers and CONNECT are deliberately not inferred.
func DefaultHTTP2FingerprintConfig() HTTP2FingerprintConfig {
	return HTTP2FingerprintConfig{
		Mode: HTTP2FingerprintObserve,
		Profiles: []HTTP2BrowserProfile{
			{Browser: "Chrome", PseudoHeaderOrders: []string{"m,a,s,p"}},
			{Browser: "Firefox", PseudoHeaderOrders: []string{"m,p,a,s"}},
		},
	}
}

// HTTP2FingerprintResult is evidence about this request, not IP reputation.
// Checked is true only when a valid order and a supported profile were compared.
// Mismatch alone does not change Verdict.IsBot or increase the rate score.
type HTTP2FingerprintResult struct {
	Checked           bool
	Mismatch          bool
	Status            string
	Browser           string
	MajorVersion      int
	PseudoHeaderOrder string
}

func (c HTTP2FingerprintConfig) validate() error {
	switch c.Mode {
	case "", HTTP2FingerprintOff, HTTP2FingerprintObserve, HTTP2FingerprintChallenge, HTTP2FingerprintCheckbox:
	default:
		return fmt.Errorf("botguard: unknown HTTP2Fingerprint mode %q", c.Mode)
	}
	for _, p := range c.Profiles {
		if p.Browser == "" || p.MinMajor < 0 || p.MaxMajor < 0 ||
			(p.MaxMajor > 0 && p.MinMajor > p.MaxMajor) || len(p.PseudoHeaderOrders) == 0 {
			return fmt.Errorf("botguard: invalid HTTP2Fingerprint profile for %q", p.Browser)
		}
		for _, order := range p.PseudoHeaderOrders {
			if normalized, ok := normalizePseudoHeaderOrder(order); !ok || normalized != order {
				return fmt.Errorf("botguard: invalid HTTP2 pseudo-header order %q", order)
			}
		}
	}
	return nil
}

func normalizePseudoHeaderOrder(raw string) (string, bool) {
	parts := strings.Split(raw, ",")
	if len(parts) != 4 {
		return "", false
	}
	seen := make(map[string]bool, 4)
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if (p != "m" && p != "a" && p != "s" && p != "p") || seen[p] {
			return "", false
		}
		seen[p], parts[i] = true, p
	}
	return strings.Join(parts, ","), true
}

// Parse only the four-component nginx/Akamai HTTP/2 fingerprint. Do not infer
// wire order from http.Header, the origin's r.Proto, JA4 or an HTTP/3 request.
func http2PseudoHeaderOrder(raw string) (string, bool) {
	if len(raw) > 2048 {
		return "", false
	}
	parts := strings.Split(raw, "|")
	if len(parts) != 4 || parts[1] == "" {
		return "", false
	}
	// Validate SETTINGS/WINDOW_UPDATE/PRIORITY syntax without treating their
	// exact values as signatures. Different values must not cause a mismatch.
	if parts[0] != "" {
		for _, setting := range strings.Split(parts[0], ";") {
			if !numericHTTP2Fields(setting, 2) {
				return "", false
			}
		}
	}
	if !numericHTTP2Fields(parts[1], 1) {
		return "", false
	}
	if parts[2] != "0" {
		for _, priority := range strings.Split(parts[2], ",") {
			if !numericHTTP2Fields(priority, 4) {
				return "", false
			}
		}
	}
	return normalizePseudoHeaderOrder(parts[3])
}

func numericHTTP2Fields(raw string, count int) bool {
	fields := strings.Split(raw, ":")
	if len(fields) != count {
		return false
	}
	for _, field := range fields {
		if field == "" {
			return false
		}
		for _, ch := range field {
			if ch < '0' || ch > '9' {
				return false
			}
		}
		if _, err := strconv.ParseUint(field, 10, 32); err != nil {
			return false
		}
	}
	return true
}

func (g *Guard) inspectHTTP2Fingerprint(r *http.Request, s Signals) HTTP2FingerprintResult {
	c := g.cfg.HTTP2Fingerprint
	result := HTTP2FingerprintResult{Status: "off"}
	if c.Mode == "" || c.Mode == HTTP2FingerprintOff {
		return result
	}
	if s.FromCloudflare {
		result.Status = "cloudflare"
		return result
	}
	if r.Method == http.MethodConnect || strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		(c.Skip != nil && c.Skip(r)) {
		result.Status = "skipped"
		return result
	}
	if s.HTTP2Fingerprint == "" {
		result.Status = "missing"
		return result
	}
	if len(r.Header.Values(g.cfg.Headers.HTTP2Fingerprint)) != 1 {
		result.Status = "invalid"
		return result
	}
	order, ok := http2PseudoHeaderOrder(s.HTTP2Fingerprint)
	if !ok {
		result.Status = "invalid"
		return result
	}
	result.PseudoHeaderOrder = order
	result.Status = "unsupported_browser"
	// Do not apply desktop/Android engine profiles to iOS wrappers or bots
	// whose UA happens to contain a Chrome compatibility token.
	ua := strings.ToLower(s.UA)
	if s.UAKind != UABrowser || strings.Contains(ua, "iphone") || strings.Contains(ua, "ipad") ||
		strings.Contains(ua, "crios/") || strings.Contains(ua, "fxios/") || strings.Contains(ua, "edgios/") {
		return result
	}
	parsed := useragent.Parse(s.UA)
	result.Browser = parsed.Name
	major, err := strconv.Atoi(strings.SplitN(parsed.Version, ".", 2)[0])
	if err != nil || major <= 0 {
		result.Status = "unsupported_version"
		return result
	}
	result.MajorVersion = major
	for _, profile := range c.Profiles {
		if !strings.EqualFold(profile.Browser, parsed.Name) {
			continue
		}
		result.Status = "unsupported_version"
		if major < profile.MinMajor || (profile.MaxMajor > 0 && major > profile.MaxMajor) {
			continue
		}
		result.Checked, result.Mismatch, result.Status = true, true, "mismatch"
		for _, allowed := range profile.PseudoHeaderOrders {
			if order == allowed {
				result.Mismatch, result.Status = false, "match"
				break
			}
		}
		return result
	}
	return result
}

func (g *Guard) challengeHTTP2Fingerprint(v Verdict) bool {
	m := g.cfg.HTTP2Fingerprint.Mode
	return v.HTTP2Fingerprint.Mismatch && !v.Cleared &&
		(m == HTTP2FingerprintChallenge || m == HTTP2FingerprintCheckbox)
}

func (g *Guard) http2Checkbox(v Verdict) bool {
	t := g.cfg.Thresholds
	return g.cfg.HTTP2Fingerprint.Mode == HTTP2FingerprintCheckbox &&
		g.challengeHTTP2Fingerprint(v) &&
		!(t.CaptchaAt > 0 && g.effChallengeScore(v) >= t.CaptchaAt)
}
