package botguard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

type reloadLog struct {
	mu                sync.Mutex
	reloads, failures int
}

func (l *reloadLog) Info(msg string, _ ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if msg == "config_reloaded" {
		l.reloads++
	}
}
func (l *reloadLog) Error(msg string, _ ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if msg == "config_reload_failed" {
		l.failures++
	}
}
func (l *reloadLog) counts() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reloads, l.failures
}

func writeReloadFile(t *testing.T, path, data string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func reloadFixture(t *testing.T, data string, customize ...func(*Config)) (*Guard, string, *reloadLog) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "botguard.conf")
	if data != "" {
		writeReloadFile(t, path, data)
	}
	p := DefaultParams()
	p.Secret = "reload-test-secret-at-least-sixteen-bytes"
	p.ConfigReloadInterval = time.Hour // deterministic manual checks by default
	p.Behavior = false
	p.HardReasons = []string{}
	p.Limits["fp"] = 1000
	p.LogPath = filepath.Join(dir, "bg.log")
	if err := os.WriteFile(p.LogPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	log := new(reloadLog)
	p.Logger = log
	p.Redis = redis.NewClient(&redis.Options{Addr: "127.0.0.1:0"})
	p.Redis.AddHook(h2RateHook{rate: "6"})
	t.Cleanup(func() { _ = p.Redis.Close() })
	loaded, err := LoadParamsFile(path, p)
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewConfig(loaded)
	for _, apply := range customize {
		apply(&cfg)
	}
	g, err := New(p.Redis, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g, path, log
}

func reloadRequest() *http.Request {
	r := httptest.NewRequest("GET", "http://example.test/search/page/200/", nil)
	r.Header.Set("User-Agent", h2ChromeUA)
	r.Header.Set("X-Real-IP", "203.0.113.8")
	return r
}

func reloadVerdict(g *Guard) Verdict {
	return g.Evaluate(context.Background(), reloadRequest())
}

func waitReload(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for a configuration change")
}

func TestConfigReloadAppliesOnlyChangedContents(t *testing.T) {
	g, path, log := reloadFixture(t, `{"limits":{"fp":1000}}`)
	if v := reloadVerdict(g); v.Decision != Allow {
		t.Fatalf("initial: %+v", v)
	}
	g.reloader.check()
	if n, _ := log.counts(); n != 0 {
		t.Fatal("unchanged file reloaded")
	}
	if err := os.Chtimes(path, time.Now(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	g.reloader.check()
	if n, _ := log.counts(); n != 0 {
		t.Fatal("touch without content change reloaded")
	}
	old, release := g.acquire()
	owner := old.fpOwner
	release()
	writeReloadFile(t, path, `{"limits":{"fp":1}}`)
	g.reloader.check()
	if v := reloadVerdict(g); v.Decision != Challenge || v.Reason != "score:fp" {
		t.Fatalf("changed limit not applied: %+v", v)
	}
	next, release := g.acquire()
	if next.fpOwner != owner || next.store.rdb != old.store.rdb {
		t.Fatal("policy reload replaced state stores")
	}
	release()
	if n, _ := log.counts(); n != 1 {
		t.Fatalf("reloads=%d", n)
	}
	// An omitted override returns to the original application base, not to
	// the values left by a previous version of the file.
	writeReloadFile(t, path, `{}`)
	g.reloader.check()
	if v := reloadVerdict(g); v.Decision != Allow || v.Limits["fp"] != 1000 {
		t.Fatalf("original base not restored: %+v", v)
	}
}

func TestConfigReloadKeepsLastGoodOnInvalidOrMissingFile(t *testing.T) {
	g, path, log := reloadFixture(t, `{"limits":{"fp":1}}`)
	for _, data := range []string{`{`, `{"secret":"short"}`, `{"enfroce":false}`, `{"limits":{"fp":0}}`} {
		writeReloadFile(t, path, data)
		g.reloader.check()
		if v := reloadVerdict(g); v.Decision != Challenge {
			t.Fatalf("bad file weakened policy: %+v", v)
		}
		n, failures := log.counts()
		g.reloader.check()
		n2, failures2 := log.counts()
		if n != n2 || failures != failures2 {
			t.Fatal("unchanged invalid file retried/logged repeatedly")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	g.reloader.check()
	if v := reloadVerdict(g); v.Decision != Challenge {
		t.Fatal("missing file weakened policy")
	}
	writeReloadFile(t, path, `{"limits":{"fp":2000}}`)
	g.reloader.check()
	if v := reloadVerdict(g); v.Decision != Allow || v.Limits["fp"] != 2000 {
		t.Fatal("valid replacement did not recover")
	}
}

func TestConfigWatcherCreatesMissingFileAndCanStop(t *testing.T) {
	g, path, _ := reloadFixture(t, "")
	writeReloadFile(t, path, `{"limits":{"fp":1},"config_reload_interval":"10ms"}`)
	// Start the short interval through the same reload operation used by
	// the watcher; its original timer still has the startup interval.
	if interval := g.reloader.check(); interval != 10*time.Millisecond {
		t.Fatalf("interval=%s", interval)
	}
	if v := reloadVerdict(g); v.Decision != Challenge {
		t.Fatal("newly created file not applied")
	}
	// A separate fixture exercises actual timer changes and its shutdown.
	auto, autoPath, _ := reloadFixture(t, `{"config_reload_interval":"10ms","limits":{"fp":1000}}`)
	writeReloadFile(t, autoPath, `{"config_reload_interval":"20ms","limits":{"fp":1}}`)
	waitReload(t, func() bool { return reloadVerdict(auto).Decision == Challenge })
	current, release := auto.acquire()
	if current.cfg.ConfigReloadInterval != 20*time.Millisecond {
		t.Fatal("new interval not applied")
	}
	release()
	writeReloadFile(t, autoPath, `{"config_reload_interval":"0s","limits":{"fp":2000}}`)
	select {
	case <-auto.reloader.done:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not stop")
	}
	if v := reloadVerdict(auto); v.Decision != Allow || v.Limits["fp"] != 2000 {
		t.Fatal("stop update not applied")
	}
}

func TestNoConfigWatcherWithoutInterval(t *testing.T) {
	p := DefaultParams()
	p.Secret = "a-secret-at-least-sixteen-bytes"
	path := paramsFileForTest(t, `{}`)
	p, err := LoadParamsFile(path, p)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(nil, NewConfig(p))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if g.reloader != nil {
		t.Fatal("watching enabled by default")
	}
	if _, err := LoadParamsFile(paramsFileForTest(t, `{"config_reload_interval":"-1s"}`), p); err == nil {
		t.Fatal("negative interval accepted")
	}
	if _, err := LoadParamsFile(paramsFileForTest(t, `{"config_reload_interval":5}`), p); err == nil {
		t.Fatal("numeric interval accepted")
	}
}

func TestReloadKeepsConnectionsAndCallbacksAttachedAfterLoad(t *testing.T) {
	path := paramsFileForTest(t, `{"config_reload_interval":"1h","disabled":true}`)
	p, err := LoadParamsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p.Secret = "runtime-secret-assigned-after-loading"
	p.SkipFunc = func(r *http.Request) bool { return r.UserAgent() == "Baiduspider/2.0" }
	log := new(reloadLog)
	p.Logger = log
	g, err := New(nil, NewConfig(p))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	writeReloadFile(t, path, `{"config_reload_interval":"1h"}`)
	g.reloader.check()
	if g.Disabled() {
		t.Fatal("runtime secret lost; valid reload rejected")
	}
	r := reloadRequest()
	r.Header.Set("User-Agent", "Baiduspider/2.0")
	w := httptest.NewRecorder()
	g.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := VerdictFromRequest(r)
		if !ok || v.Reason != "skipped" {
			t.Error("runtime SkipFunc lost")
		}
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("runtime callback request returned %d", w.Code)
	}
	if n, _ := log.counts(); n != 1 {
		t.Fatal("runtime logger lost")
	}
}

func TestReloadRetiresResourcesAfterInflightRequestsFinish(t *testing.T) {
	g, path, _ := reloadFixture(t, `{}`)
	old, release := g.acquire()
	resource := old.fpOwner
	store := &fingerprintStore{stop: make(chan struct{}), done: make(chan struct{})}
	resource.store, old.fps = store, store
	go func() { <-store.stop; close(store.done) }()
	writeReloadFile(t, path, `{"limits":{"fp":1}}`)
	g.reloader.check()
	closed := make(chan struct{})
	go func() { g.Close(); close(closed) }()
	waitReload(t, func() bool {
		g.reloader.mu.RLock()
		defer g.reloader.mu.RUnlock()
		return g.reloader.current == nil
	})
	select {
	case <-store.stop:
		t.Error("resource closed while an old request held it")
	default:
	}
	select {
	case <-closed:
		t.Error("Close returned with an old request still active")
	default:
	}
	release()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not finish")
	}
	if resource.refs.Load() != 0 {
		t.Fatal("retired resource reference leaked")
	}
	g.Close() // idempotent
}

func TestReloadPinsInflightRequestAndPreservesClearance(t *testing.T) {
	g, path, _ := reloadFixture(t, `{}`)
	entered, leave, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	w := httptest.NewRecorder()
	go func() {
		defer close(done)
		g.HTTPMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			close(entered)
			<-leave
		})).ServeHTTP(w, reloadRequest())
	}()
	<-entered
	current, release := g.acquire()
	cookies := httptest.NewRecorder()
	current.issueClearance(cookies, current.extract(reloadRequest()), false)
	token, _ := current.issueToken(current.extract(reloadRequest()), 1)
	release()
	writeReloadFile(t, path, `{"limits":{"fp":1}}`)
	g.reloader.check()
	updated, unpin := g.acquire()
	if _, ok := updated.parseToken(token); !ok {
		t.Error("issued token lost across policy reload")
	}
	unpin()
	w2 := httptest.NewRecorder()
	g.HTTPMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unchallenged after update") })).ServeHTTP(w2, reloadRequest())
	if w2.Code != http.StatusServiceUnavailable {
		t.Errorf("new request code=%d", w2.Code)
	}
	close(leave)
	<-done
	if w.Code != http.StatusOK || w.Header().Get("X-BG-Decision") != "allow" {
		t.Fatal("in-flight request changed policy")
	}
	r := reloadRequest()
	for _, cookie := range cookies.Result().Cookies() {
		r.AddCookie(cookie)
	}
	if v := g.Evaluate(context.Background(), r); !v.Cleared || v.Decision != Allow {
		t.Fatalf("clearance lost: %+v", v)
	}
}

func TestReloadPreservesRuntimeHooks(t *testing.T) {
	var verdicts, failures atomic.Int32
	g, path, _ := reloadFixture(t, `{}`, func(cfg *Config) {
		cfg.KeyPrefix = "custom:"
		cfg.FailOpen = false
		cfg.OnVerdict = func(Verdict) { verdicts.Add(1) }
		cfg.OnError = func(error) { failures.Add(1) }
		cfg.Challenge.VerifyPath = "/custom/verify"
		cfg.Thresholds.ChallengeFailsBeforeBlock = 13
	})
	writeReloadFile(t, path, `{"limits":{"fp":1}}`)
	g.reloader.check()
	current, release := g.acquire()
	if current.cfg.KeyPrefix != "custom:" || current.cfg.FailOpen || current.cfg.Challenge.VerifyPath != "/custom/verify" || current.cfg.Thresholds.ChallengeFailsBeforeBlock != 13 {
		t.Error("non-file runtime settings were reset")
	}
	release()
	g.HTTPMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), reloadRequest())
	if verdicts.Load() != 1 {
		t.Error("OnVerdict lost")
	}
	writeReloadFile(t, path, `{`)
	g.reloader.check()
	if failures.Load() != 1 {
		t.Error("OnError lost")
	}
}

func TestSearchBotsStillBypassRatesAcrossReload(t *testing.T) {
	g, path, _ := reloadFixture(t, `{}`)
	writeReloadFile(t, path, `{"limits":{"fp":0.001,"ip":0.001}}`)
	g.reloader.check()
	for _, tc := range []struct{ ua, asn, name string }{
		{"Googlebot/2.1", "15169", "Googlebot"},
		{"bingbot/2.0", "8075", "Bingbot"},
		{"YandexBot/3.0", "13238", "YandexBot"},
		{"Baiduspider/2.0", "4837", "Baiduspider"},
		{"Applebot/0.1", "714", "Applebot"},
	} {
		r := reloadRequest()
		r.Header.Set("User-Agent", tc.ua)
		r.Header.Set("X-ASN", tc.asn)
		v := g.Evaluate(context.Background(), r)
		if v.Decision != Allow || v.Score != 0 || v.Reason != "bot_ok:"+tc.name || len(v.Rates) != 0 {
			t.Errorf("legitimate %s was evaluated/challenged: %+v", tc.name, v)
		}
	}
}

func TestReloadStatsAuthAndDisabledRoutes(t *testing.T) {
	g, path, _ := reloadFixture(t, `{"disabled":true}`)
	routes := g.Routes()
	if len(routes) == 0 {
		t.Fatal("watched disabled guard must register dormant routes")
	}
	var stats, checkbox http.HandlerFunc
	for _, route := range routes {
		switch route.Path {
		case "/__bg/stats":
			stats = route.Handler
		case "/__bg/test-checkbox":
			checkbox = route.Handler
		}
	}
	if stats == nil || checkbox == nil {
		t.Fatal("missing reloadable routes")
	}
	w := httptest.NewRecorder()
	stats(w, httptest.NewRequest("GET", "/__bg/stats?format=json", nil))
	if w.Code != http.StatusNotFound {
		t.Fatal("disabled stats exposed")
	}
	writeReloadFile(t, path, `{"disabled":false,"stats_user":"first","stats_password":"one"}`)
	g.reloader.check()
	w = httptest.NewRecorder()
	checkbox(w, reloadRequest())
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Verify you are human") {
		t.Fatal("enabled endpoint not active")
	}
	checkAuth := func(user, password string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/__bg/stats?format=json", nil)
		r.SetBasicAuth(user, password)
		w := httptest.NewRecorder()
		stats(w, r)
		if w.Code != want {
			t.Fatalf("auth %s: got %d want %d", user, w.Code, want)
		}
	}
	checkAuth("first", "one", http.StatusOK)
	writeReloadFile(t, path, `{"stats_user":"second","stats_password":"two"}`)
	g.reloader.check()
	checkAuth("first", "one", http.StatusUnauthorized)
	checkAuth("second", "two", http.StatusOK)
}

func TestReloadRulesAreGuardLocalUnderConcurrentRequests(t *testing.T) {
	g, path, _ := reloadFixture(t, `{"rules":[{"match":"PartnerCrawler","action":"block"}]}`)
	other, _, _ := reloadFixture(t, `{"rules":[{"match":"PartnerCrawler","action":"allow"}]}`)
	request := func() *http.Request { r := reloadRequest(); r.Header.Set("User-Agent", "PartnerCrawler/1.0"); return r }
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for n := 0; n < 4; n++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					g.Evaluate(context.Background(), request())
					if other.Evaluate(context.Background(), request()).Decision != Allow {
						t.Error("another guard's rule changed")
						return
					}
				}
			}
		}()
	}
	for n := 0; n < 12; n++ {
		action := "allow"
		if n%2 == 0 {
			action = "block"
		}
		writeReloadFile(t, path, `{"rules":[{"match":"PartnerCrawler","action":"`+action+`"}]}`)
		g.reloader.check()
	}
	close(stop)
	readers.Wait()
	if v := g.Evaluate(context.Background(), request()); v.Decision != Allow {
		t.Fatal("final rule not applied")
	}
}
