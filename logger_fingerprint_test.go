package botguard

import (
	"math"
	"net/http/httptest"
	"testing"
)

type fingerprintLogCapture struct {
	fields map[string]any
}

func TestAllowedLogSamplingControlsVolume(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rate     float64
		all      bool
		decision Decision
		mismatch bool
		logged   bool
	}{
		{"off", 0, false, Allow, false, false},
		{"sample all", 1, false, Allow, false, true},
		{"full allow logging", 0, true, Allow, false, true},
		{"challenge not sampled", 0, false, Challenge, false, true},
		{"mismatch not sampled", 0, false, Allow, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig([]byte("0123456789abcdef0123456789abcdef"))
			log := new(fingerprintLogCapture)
			cfg.Logger, cfg.LogAllowed, cfg.LogAllowedSampleRate = log, tc.all, tc.rate
			g, err := New(nil, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.Close)
			v := Verdict{Decision: tc.decision, HTTP2Fingerprint: HTTP2FingerprintResult{Mismatch: tc.mismatch}}
			g.logVerdict(v)
			if (log.fields != nil) != tc.logged {
				t.Fatal("incorrect logging gate")
			}
			if tc.logged && log.fields["log_sample_rate"] != 1.0 {
				t.Fatal("wrong sample metadata")
			}
		})
	}
	for _, rate := range []float64{-1, 2, math.NaN()} {
		cfg := DefaultConfig([]byte("0123456789abcdef0123456789abcdef"))
		cfg.LogAllowedSampleRate = rate
		if _, err := New(nil, cfg); err == nil {
			t.Fatalf("invalid log sampling rate accepted: %v", rate)
		}
	}
	p, err := LoadParamsFile(paramsFileForTest(t, `{"log_allowed_sample_rate": 0.05}`))
	if err != nil || NewConfig(p).LogAllowedSampleRate != 0.05 {
		t.Fatalf("sampling did not reach config: %v", err)
	}
}

func (c *fingerprintLogCapture) Info(msg string, kv ...any) {
	if msg != "verdict" {
		return
	}
	c.fields = make(map[string]any)
	for i := 0; i+1 < len(kv); i += 2 {
		c.fields[kv[i].(string)] = kv[i+1]
	}
}

func (*fingerprintLogCapture) Error(string, ...any) {}

func TestVerdictLogDistinguishesCloudflareHTTPFingerprint(t *testing.T) {
	for _, ja4 := range []string{"", "-", "t13d1517h2_tls-fingerprint"} {
		t.Run(ja4, func(t *testing.T) {
			cfg := DefaultConfig([]byte("0123456789abcdef0123456789abcdef"))
			log := new(fingerprintLogCapture)
			cfg.Logger, cfg.LogAllowed = log, true
			g, err := New(nil, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.Close)
			r := httptest.NewRequest("GET", "http://example.test/porn/test/?secret=not-for-the-log", nil)
			r.Header.Set("User-Agent", h2ChromeUA)
			r.Header.Set("CF-Ray", "trusted-edge-AMS")
			r.Header.Set("X-JA4", ja4)
			v := g.passiveVerdict(r, "ok")
			v.Enforced = true
			g.logVerdict(v)
			kind := "http"
			if ja4 != "" && ja4 != "-" {
				kind = "ja4"
			}
			if log.fields["fingerprint_kind"] != kind || log.fields["from_cloudflare"] != true ||
				log.fields["path"] != "/porn/test/" || log.fields["enforced"] != true {
				t.Fatalf("missing diagnostics: %+v", log.fields)
			}
			if log.fields["fingerprint"] != v.Signals.FPrint || log.fields["ja4"] != v.Signals.FPrint ||
				log.fields["http_fingerprint"] != v.Signals.HTTPFP || v.Signals.HTTPFP == "" {
				t.Fatal("fingerprint metadata does not match the evaluated request")
			}
			if log.fields["http2_status"] != "cloudflare" {
				t.Fatal("Cloudflare connection must not be checked against the browser UA")
			}
		})
	}
}
