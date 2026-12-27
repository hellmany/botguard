package botguard

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"
)

const h2ChromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
const h2FirefoxUA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

func h2Request(ua, order string) *http.Request {
	r := httptest.NewRequest("GET", "https://example.com/page", nil)
	r.Header.Set("User-Agent", ua)
	r.Header.Set("X-Real-IP", "203.0.113.8")
	r.Header.Set("X-Fingerprint", "1:65536;2:0;4:6291456;6:262144|15663105|0|"+order)
	return r // r.Proto is HTTP/1.1 at an nginx origin, despite the captured H2.
}

func TestHTTP2FingerprintEvidence(t *testing.T) {
	g := testGuard(t)
	defer g.Close()
	for _, tc := range []struct {
		name, ua, order, cf, status string
	}{
		{"chrome", h2ChromeUA, "m,a,s,p", "", "match"},
		{"firefox", h2FirefoxUA, "m,p,a,s", "", "match"},
		{"claimed chrome", h2ChromeUA, "m,p,a,s", "", "mismatch"},
		{"cloudflare", h2ChromeUA, "m,p,a,s", "abc123-AMS", "cloudflare"},
		{"dash is no CF", h2ChromeUA, "m,a,s,p", "-", "match"},
		{"duplicate pseudo", h2ChromeUA, "m,a,s,m", "", "invalid"},
		{"incomplete", h2ChromeUA, "m,a,s", "", "invalid"},
		{"unknown browser", "curl/8.0", "m,a,s,p", "", "unsupported_browser"},
		{"ios chrome", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 CriOS/131.0.0.0 Mobile/15E148 Safari/604.1", "m,p,a,s", "", "unsupported_browser"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := h2Request(tc.ua, tc.order)
			r.Header.Set("CF-Ray", tc.cf)
			v := g.passiveVerdict(r, "disabled")
			if v.HTTP2Fingerprint.Status != tc.status {
				t.Fatalf("got %+v, want %s", v.HTTP2Fingerprint, tc.status)
			}
			checked := tc.status == "match" || tc.status == "mismatch"
			if v.HTTP2Fingerprint.Checked != checked || v.HTTP2Fingerprint.Mismatch != (tc.status == "mismatch") {
				t.Fatalf("inconsistent result %+v", v.HTTP2Fingerprint)
			}
			if tc.ua == h2ChromeUA && v.IsBot {
				t.Fatal("transport mismatch alone classified a browser as a bot")
			}
		})
	}
	t.Run("unknown input is not a mismatch", func(t *testing.T) {
		for _, raw := range []string{"", "-", "m,p,a,s", "|||m,p,a,s", "bogus|0|0|m,p,a,s", "1:1|1|::|m,p,a,s", "1:1|:|0|m,p,a,s", strings.Repeat("1", 2050)} {
			r := h2Request(h2ChromeUA, "m,p,a,s")
			r.Header.Set("X-Fingerprint", raw)
			v := g.passiveVerdict(r, "")
			if v.HTTP2Fingerprint.Checked || v.HTTP2Fingerprint.Mismatch {
				t.Fatalf("invalid/unavailable input was compared: %+v", v.HTTP2Fingerprint)
			}
		}
	})
	t.Run("duplicate metadata", func(t *testing.T) {
		r := h2Request(h2ChromeUA, "m,p,a,s")
		r.Header.Add("X-Fingerprint", r.Header.Get("X-Fingerprint"))
		if got := g.passiveVerdict(r, "").HTTP2Fingerprint.Status; got != "invalid" {
			t.Fatal(got)
		}
	})
	t.Run("known bot using Chrome token", func(t *testing.T) {
		r := h2Request(h2ChromeUA+" (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "m,p,a,s")
		if v := g.passiveVerdict(r, ""); v.HTTP2Fingerprint.Checked || !v.IsBot {
			t.Fatalf("known crawler compared with browser profile: %+v", v)
		}
	})
}

func TestHTTP2FingerprintConfiguration(t *testing.T) {
	g := testGuard(t)
	defer g.Close()
	r := h2Request(h2ChromeUA, "m,p,a,s")
	g.cfg.Headers.Cloudflare = "X-From-Cloudflare"
	for flag, want := range map[string]string{"1": "cloudflare", "true": "cloudflare", "0": "mismatch", "false": "mismatch"} {
		r.Header.Set("X-From-Cloudflare", flag)
		if got := g.passiveVerdict(r, "").HTTP2Fingerprint.Status; got != want {
			t.Fatalf("CF flag %s: got %s, want %s", flag, got, want)
		}
	}
	r.Header.Del("X-From-Cloudflare")
	g.cfg.HTTP2Fingerprint.Profiles = []HTTP2BrowserProfile{
		{Browser: "Chrome", MinMajor: 132, MaxMajor: 140, PseudoHeaderOrders: []string{"m,a,s,p"}},
	}
	if got := g.passiveVerdict(r, "").HTTP2Fingerprint.Status; got != "unsupported_version" {
		t.Fatal(got)
	}
	g.cfg.HTTP2Fingerprint.Skip = func(*http.Request) bool { return true }
	if got := g.passiveVerdict(r, "").HTTP2Fingerprint.Status; got != "skipped" {
		t.Fatal(got)
	}
	g.cfg.HTTP2Fingerprint.Mode = HTTP2FingerprintOff
	if got := g.passiveVerdict(r, "").HTTP2Fingerprint.Status; got != "off" {
		t.Fatal(got)
	}
	for _, invalid := range []HTTP2FingerprintConfig{
		{Mode: "block"},
		{Profiles: []HTTP2BrowserProfile{{Browser: "Chrome", PseudoHeaderOrders: []string{"m,m,a,s"}}}},
		{Profiles: []HTTP2BrowserProfile{{Browser: "Chrome", MinMajor: 140, MaxMajor: 131, PseudoHeaderOrders: []string{"m,a,s,p"}}}},
	} {
		if invalid.validate() == nil {
			t.Fatalf("accepted invalid config %+v", invalid)
		}
	}
}

func TestHTTP2MismatchIsLoggedInObserveMode(t *testing.T) {
	g := testGuard(t)
	defer g.Close()
	cap := &capture{}
	g.log = cap
	v := g.passiveVerdict(h2Request(h2ChromeUA, "m,p,a,s"), "ok")
	g.logVerdict(v)
	if len(cap.msgs) != 1 || v.Decision != Allow || v.Score != 0 {
		t.Fatalf("observation missing or changed decision: %+v, logs=%v", v, cap.msgs)
	}
}

// Supply deterministic low/high rates through Redis's public hook, without a
// network server. This exercises the real evaluation and middleware branches.
type h2RateHook struct {
	redis.Hook
	rate string
}

func (h h2RateHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		switch cmd.Name() {
		case "get":
			cmd.SetErr(redis.Nil)
			return redis.Nil
		case "evalsha":
			n, ok := cmd.Args()[2].(int)
			if !ok {
				return fmt.Errorf("unexpected script key count %v", cmd.Args()[2])
			}
			values := make([]any, n)
			for i := range values {
				values[i] = h.rate
			}
			cmd.(*redis.Cmd).SetVal(values)
			return nil
		default:
			return fmt.Errorf("unexpected Redis command %s", cmd.Name())
		}
	}
}

func (h h2RateHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h h2RateHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestHTTP2FingerprintPolicy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      HTTP2FingerprintMode
		enforce   bool
		disabled  bool
		cleared   bool
		cf        bool
		rate      string
		code      int
		decision  Decision
		wantStage string
	}{
		{"observe", HTTP2FingerprintObserve, true, false, false, false, "1", 200, Allow, ""},
		{"monitor", HTTP2FingerprintCheckbox, false, false, false, false, "1", 200, Challenge, ""},
		{"pow", HTTP2FingerprintChallenge, true, false, false, false, "1", 503, Challenge, "Checking your browser"},
		{"checkbox", HTTP2FingerprintCheckbox, true, false, false, false, "1", 503, Challenge, "Verify you are human"},
		{"captcha wins", HTTP2FingerprintCheckbox, true, false, false, false, "1", 503, Challenge, "Enter the characters shown below"},
		{"off", HTTP2FingerprintOff, true, false, false, false, "1", 200, Allow, ""},
		{"disabled", HTTP2FingerprintCheckbox, true, true, false, false, "1", 200, Allow, ""},
		{"clearance", HTTP2FingerprintCheckbox, true, false, true, false, "1", 200, Allow, ""},
		{"cloudflare", HTTP2FingerprintCheckbox, true, false, false, true, "1", 200, Allow, ""},
		{"existing block wins", HTTP2FingerprintCheckbox, true, false, false, false, "2100", 403, Block, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultParams()
			p.Secret = "0123456789abcdef0123456789abcdef"
			p.Enforce, p.Disabled = tc.enforce, tc.disabled
			p.HTTP2Fingerprint.Mode = tc.mode
			cfg := NewConfig(p)
			cfg.Behavior.Enabled = false
			if tc.name == "captcha wins" {
				cfg.Thresholds.CaptchaAt = 0.5
			}
			cfg.Dimensions = []Dimension{{Name: "ip", Limit: 100, Key: func(s Signals) string { return s.IPStr }}}
			rdb := redis.NewClient(&redis.Options{})
			rdb.AddHook(h2RateHook{rate: tc.rate})
			defer rdb.Close()
			g, err := New(rdb, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			r := h2Request(h2ChromeUA, "m,p,a,s")
			if tc.cf {
				r.Header.Set("CF-Ray", "trusted-edge-AMS")
			}
			if tc.cleared {
				w := httptest.NewRecorder()
				g.issueClearance(w, g.extract(r), true)
				r.AddCookie(w.Result().Cookies()[0])
			}
			v := g.Evaluate(context.Background(), r)
			if v.Decision != tc.decision || v.IsBot {
				t.Fatalf("unexpected decision %+v", v)
			}
			w := httptest.NewRecorder()
			g.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, ok := VerdictFromRequest(r); !ok {
					t.Error("no verdict in application context")
				}
				w.WriteHeader(200)
			})).ServeHTTP(w, r)
			if w.Code != tc.code || (tc.wantStage != "" && !strings.Contains(w.Body.String(), tc.wantStage)) {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
