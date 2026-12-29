package botguard

import (
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func paramsFileForTest(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "botguard.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadParamsFileFallback(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "missing.json"), paramsFileForTest(t, `{}`)} {
		p, err := LoadParamsFile(path)
		p.configFile = nil // installation metadata is not an effective setting
		if err != nil || !reflect.DeepEqual(p, DefaultParams()) {
			t.Fatalf("default fallback for %q: params=%+v err=%v", path, p, err)
		}
		base := DefaultParams()
		base.Enforce, base.Behavior, base.LogAllowed = false, false, true
		base.ChallengeAt, base.CheckboxAt, base.Secret = 2, 0, "caller-secret-not-from-file"
		base.Limits = map[string]float64{"ip": 123}
		p, err = LoadParamsFile(path, base)
		p.configFile = nil
		if err != nil || !reflect.DeepEqual(p, base) {
			t.Fatalf("base fallback for %q changed settings: params=%+v err=%v", path, p, err)
		}
	}
}

func TestLoadParamsFilePrecedenceAndIsolation(t *testing.T) {
	base := DefaultParams()
	base.Enforce, base.LogAllowed, base.Secret = true, true, "caller-secret-stays-here"
	base.LogAllowedSampleRate = 0.25
	base.ChallengeAt = 3
	base.Limits["ip"], base.Limits["fp"] = 123, 456
	base.Rules = []Rule{{Match: "keep-if-absent", Action: RuleBlock}}
	base.HTTP2Fingerprint.Mode = HTTP2FingerprintChallenge
	base.HTTP2Fingerprint.Skip = func(*http.Request) bool { return true }
	base.SkipFunc = func(*http.Request) bool { return true }
	base.Redis = redis.NewClient(&redis.Options{Addr: "127.0.0.1:0"})
	t.Cleanup(func() { _ = base.Redis.Close() })
	base.DB = new(sql.DB)
	base.Logger = StdLogger{}
	path := paramsFileForTest(t, `{
		"enforce": false, "behavior": false, "log_allowed": false, "log_allowed_sample_rate": 0,
		"checkbox_at": 0, "sample_rate": 0, "cloudflare_header": "X-Trusted-CF",
		"window": "30s", "clearance_ttl": "2h", "token_ttl": "90s",
		"limits": {"ip": 25}, "trusted_ips": [], "hard_reasons": [],
		"http2_fingerprint": {"mode": "observe"}
	}`)
	p, err := LoadParamsFile(path, base)
	if err != nil {
		t.Fatal(err)
	}
	if p.Enforce || p.Behavior || p.LogAllowed || p.LogAllowedSampleRate != 0 || p.CheckboxAt != 0 || p.SampleRate != 0 {
		t.Fatalf("false/zero overrides lost: %+v", p)
	}
	if p.ChallengeAt != 3 || p.Secret != base.Secret || p.BlockAt != DefaultParams().BlockAt {
		t.Fatal("omitted settings must keep the caller's values and defaults")
	}
	if p.Window != 30*time.Second || p.ClearanceTTL != 2*time.Hour || p.TokenTTL != 90*time.Second {
		t.Fatal("duration strings not applied")
	}
	if p.CloudflareHeader != "X-Trusted-CF" || len(p.TrustedIPs) != 0 || len(p.HardReasons) != 0 {
		t.Fatal("file values and empty lists not applied")
	}
	if p.Limits["ip"] != 25 || p.Limits["fp"] != 456 || p.Limits["subnet"] != 2500 {
		t.Fatalf("limits must merge by key: %v", p.Limits)
	}
	if base.Limits["ip"] != 123 || len(base.TrustedIPs) == 0 || len(base.HardReasons) == 0 {
		t.Fatal("file loading mutated the caller's base")
	}
	if p.Redis != base.Redis || p.DB != base.DB || p.Logger != base.Logger ||
		!p.SkipFunc(nil) || !p.HTTP2Fingerprint.Skip(nil) {
		t.Fatal("runtime dependencies and callbacks changed")
	}
	if p.HTTP2Fingerprint.Mode != HTTP2FingerprintObserve ||
		!reflect.DeepEqual(p.HTTP2Fingerprint.Profiles, base.HTTP2Fingerprint.Profiles) ||
		!reflect.DeepEqual(p.Rules, base.Rules) {
		t.Fatal("nested partial override lost existing settings")
	}
	p.Limits["fp"] = 999
	if base.Limits["fp"] != 456 {
		t.Fatal("limits map aliases the caller's map")
	}
}

func TestLoadParamsFileRulesAndProfilesReachGuard(t *testing.T) {
	oldBlockAI, oldRules, oldMode := blockAICrawlers, customRules, customRulesMode
	t.Cleanup(func() {
		blockAICrawlers, customRules, customRulesMode = oldBlockAI, oldRules, oldMode
	})
	p, err := LoadParamsFile(paramsFileForTest(t, `{
		"secret": "file-secret-at-least-sixteen-bytes",
		"disabled": true,
		"rules_mode": "append",
		"rules": [{"match": "our-scraper", "action": "block", "bot_name": "Test scraper", "asns": [123], "comment": "test rule"}],
		"http2_fingerprint": {"profiles": [{"browser": "Chrome", "min_major": 130, "max_major": 131, "pseudo_header_orders": ["m,a,s,p"]}]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || p.Rules[0].BotName != "Test scraper" || p.Rules[0].ASNs[0] != 123 {
		t.Fatalf("rules not loaded: %+v", p.Rules)
	}
	if len(p.HTTP2Fingerprint.Profiles) != 1 || p.HTTP2Fingerprint.Profiles[0].MaxMajor != 131 {
		t.Fatal("profiles not replaced")
	}
	cfg := NewConfig(p)
	g, err := New(nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if !g.Disabled() || g.cfg.HTTP2Fingerprint.Mode != HTTP2FingerprintObserve {
		t.Fatal("loaded parameters did not reach the guard")
	}
	kind, bot := g.classifyUA("our-scraper/1.0")
	if kind != UABadBot || bot == nil || bot.Name != "Test scraper" {
		t.Fatal("loaded rule did not reach classification")
	}
}

func TestLoadParamsFileRejectsInvalidConfig(t *testing.T) {
	cases := []string{
		``, `[]`, `true`, `null`, `{} {}`, `{"enfroce": true}`, `{"enforce": "yes"}`,
		`{"enforce": null}`, `{"limits": {"ip": null}}`, `{"rules": [null]}`,
		`{"redis": "redis://example"}`, `{"db": "example"}`, `{"logger": {}}`, `{"skip_func": "x"}`,
		`{"window": 60}`, `{"window": ""}`, `{"window": "-1s"}`, `{"token_ttl": "0s"}`,
		`{"limits": {"fp_typo": 1}}`, `{"limits": {"ip": 0}}`, `{"limits": {"ip": -1}}`,
		`{"block_at": 0}`, `{"challenge_at": -1}`, `{"checkbox_at": -1}`, `{"captcha_at": -1}`,
		`{"sample_rate": 2}`, `{"stats_max_bytes": -1}`, `{"base_difficulty": 0}`, `{"max_difficulty": 257}`,
		`{"log_allowed_sample_rate": -1}`, `{"log_allowed_sample_rate": 2}`,
		`{"rules_mode": "typo"}`, `{"referer_mode": "typo"}`, `{"store_dialect": "typo"}`,
		`{"rules": [{}]}`, `{"rules": [{"match": "x", "action": "typo"}]}`,
		`{"http2_fingerprint": {"mode": "block"}}`, `{"http2_fingerprint": {"skip": true}}`,
		`{"http2_fingerprint": {"profiles": [{"browser": "Chrome", "pseudo_header_orders": ["m,m,s,p"]}]}}`,
	}
	for _, data := range cases {
		t.Run(data, func(t *testing.T) {
			if _, err := LoadParamsFile(paramsFileForTest(t, data)); err == nil {
				t.Fatal("invalid file was silently accepted")
			}
		})
	}
	if _, err := LoadParamsFile(t.TempDir()); err == nil {
		t.Fatal("directory read error was treated as a missing file")
	}
	if _, err := LoadParamsFile("", DefaultParams(), DefaultParams()); err == nil {
		t.Fatal("multiple bases accepted")
	}
	if _, err := LoadParamsFile(paramsFileForTest(t, strings.Repeat(" ", (1<<20)+1))); err == nil {
		t.Fatal("oversized file accepted")
	}
}

func TestExampleParamsFile(t *testing.T) {
	p, err := LoadParamsFile("botguard.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if p.Enforce || p.HTTP2Fingerprint.Mode != HTTP2FingerprintObserve || p.Window != time.Minute {
		t.Fatal("example must start in monitor mode with the documented defaults")
	}
}
