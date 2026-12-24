package botguard

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/redis/go-redis/v9"
)

// The zero Mode stays ModeMonitor.
func TestZeroModeIsMonitor(t *testing.T) {
	var m Mode
	if m != ModeMonitor {
		t.Fatalf("the zero Mode is %d, it must be ModeMonitor", m)
	}
	if ModeOff == ModeMonitor || ModeOff == ModeEnforce {
		t.Error("ModeOff collides with another mode")
	}
}

func TestDisabledSetsModeOff(t *testing.T) {
	p := DefaultParams()
	p.Secret = "0123456789abcdef0123456789abcdef"
	p.Enforce = true // Disabled must win
	p.Disabled = true
	p.DB = new(sql.DB) // a disabled guard must never try to use this database
	p.StoreDSN = "fingerprints"
	cfg := NewConfig(p)
	if cfg.Mode != ModeOff {
		t.Errorf("Mode = %d, want ModeOff even with Enforce set", cfg.Mode)
	}
	if cfg.Store.Enabled || cfg.Store.DB != nil {
		t.Error("the statistics store must be off too")
	}
}

func TestModeOffDisablesStoreWithDirectConfig(t *testing.T) {
	cfg := DefaultConfig([]byte("0123456789abcdef0123456789abcdef"))
	cfg.Mode = ModeOff
	cfg.Store.Enabled = true
	cfg.Store.DB = new(sql.DB)
	g, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.cfg.Store.Enabled || g.cfg.Store.DB != nil {
		t.Fatal("ModeOff retained an active database store")
	}
}

func TestPassiveVerdictWithoutProtectionOrStores(t *testing.T) {
	var dials atomic.Int32
	rdb := redis.NewClient(&redis.Options{
		MaxRetries: -1,
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("unexpected Redis access")
		},
	})
	defer rdb.Close()
	for _, disabled := range []bool{true, false} {
		name := "skipped"
		if disabled {
			name = "disabled"
		}
		t.Run(name, func(t *testing.T) {
			p := DefaultParams()
			p.Secret = "0123456789abcdef0123456789abcdef"
			p.Disabled = disabled
			p.SkipPaths = []string{"/passive"}
			p.TrackingCookie = "tracking"
			cfg := NewConfig(p)
			cfg.OnVerdict = func(Verdict) { t.Error("passive request called OnVerdict") }
			g, err := New(rdb, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			for _, tc := range []struct {
				ua   string
				kind UAKind
				bot  bool
			}{
				{"Googlebot/2.1", UAKnownBot, true},
				{"AhrefsBot/7.0", UABadBot, true},
				{"curl/8.0", UAToolAgent, true},
				{"GPTBot/1.0", UAAIBot, true},
				{"Discordbot/2.0", UABehavioral, true},
				{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", UABrowser, false},
				{"", UAEmpty, false},
			} {
				r := httptest.NewRequest("GET", "http://example.com/passive", nil)
				r.Header.Set("User-Agent", tc.ua)
				r.Header.Set("X-Real-IP", "203.0.113.10")
				r.Header.Set("X-Usertype", "hosting")
				w := httptest.NewRecorder()
				g.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					v, ok := VerdictFromRequest(r)
					if !ok || v.IsBot != tc.bot || v.Signals.UAKind != tc.kind {
						t.Errorf("UA %q: seen=%v, IsBot=%v, kind=%v", tc.ua, ok, v.IsBot, v.Signals.UAKind)
					}
					if v.Signals.IPStr != "203.0.113.10" || v.Reason != name || v.Enforced || v.Decision != Allow || v.Score != 0 || len(v.Rates) != 0 {
						t.Errorf("unexpected passive verdict: %+v", v)
					}
					w.WriteHeader(http.StatusAccepted)
				})).ServeHTTP(w, r)
				if w.Code != http.StatusAccepted || len(w.Header()) != 0 {
					t.Errorf("passive request altered response: %d %v", w.Code, w.Header())
				}
				if disabled {
					v := g.Evaluate(context.Background(), r)
					if v.IsBot != tc.bot || v.Reason != "disabled" {
						t.Errorf("direct Evaluate disagrees: %+v", v)
					}
				}
			}
		})
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("passive classification attempted %d Redis connections", n)
	}
}

// Allowed crawlers are still bots: enforcement and detection are independent.
func TestAllowedBotClassificationInEnabledModes(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		p := DefaultParams()
		p.Secret = "0123456789abcdef0123456789abcdef"
		p.Enforce = enforce
		g, err := New(nil, NewConfig(p))
		if err != nil {
			t.Fatal(err)
		}
		seen := false
		r := httptest.NewRequest("GET", "http://example.com/", nil)
		r.Header.Set("User-Agent", "Googlebot/2.1")
		r.Header.Set("X-ASN", "15169")
		w := httptest.NewRecorder()
		g.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v, ok := VerdictFromRequest(r)
			seen = ok
			if !v.IsBot || v.Decision != Allow || v.Enforced != enforce || v.Signals.UAKind != UAKnownBot {
				t.Errorf("enforce=%v: unexpected verdict %+v", enforce, v)
			}
		})).ServeHTTP(w, r)
		g.Close()
		if !seen {
			t.Fatalf("enforce=%v: application did not receive a verdict", enforce)
		}
	}
}

// A disabled guard passes the request through untouched, without verdict
// headers.
func TestDisabledPassesEverythingThrough(t *testing.T) {
	p := DefaultParams()
	p.Secret = "0123456789abcdef0123456789abcdef"
	p.Disabled = true
	g, err := New(nil, NewConfig(p))
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	g.RegisterMux(mux)
	reached := false
	mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		reached = true
		_, _ = w.Write([]byte("ok"))
	})

	// A request that would normally be challenged outright.
	r := httptest.NewRequest("GET", "http://example.com/x", nil)
	r.Header.Set("X-Usertype", "hosting")
	r.Header.Set("User-Agent", "curl/8.0")
	w := httptest.NewRecorder()
	g.HTTPMiddleware(mux).ServeHTTP(w, r)

	if !reached {
		t.Fatal("the request did not reach the application")
	}
	if w.Code != 200 {
		t.Errorf("status %d, want 200", w.Code)
	}
	if h := w.Header().Get("X-BG-Decision"); h != "" {
		t.Errorf("a disabled guard still stamped a verdict: %q", h)
	}
}

// Register must not add the challenge endpoints when the guard is off.
func TestDisabledRegistersNoRoutes(t *testing.T) {
	p := DefaultParams()
	p.Secret = "0123456789abcdef0123456789abcdef"
	p.Disabled = true
	g, _ := New(nil, NewConfig(p))

	if n := len(g.Routes()); n != 0 {
		t.Errorf("%d routes registered, want none", n)
	}
}
