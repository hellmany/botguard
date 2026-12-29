package botguard

import (
	"net/http/httptest"
	"testing"
)

func TestConfiguredSignalHeaders(t *testing.T) {
	p := DefaultParams()
	p.Secret = "a-secret-at-least-sixteen-bytes"
	p.TrustedASN = nil
	p.Headers.IP = "X-Visitor-IP"
	p.Headers.UserAgent = "X-Visitor-UA"
	p.Headers.JA4 = "X-Visitor-JA4"
	p.Headers.ASN = "X-Visitor-ASN"
	p.Headers.ASNOrg = "X-Visitor-Org"
	p.Headers.Country = "X-Visitor-Country"
	p.Headers.CountryFallback = "X-Visitor-Fallback"
	p.Headers.UsageType = "X-Visitor-Usage"
	p.Headers.ConnectionType = "X-Visitor-Connection"
	p.Headers.Referer = "X-Visitor-Referer"
	p.Headers.ForwardedProto = "X-Visitor-Proto"
	p.Headers.Accept = "X-Visitor-Accept"
	cfg := NewConfig(p)
	g := &Guard{cfg: cfg, trustedASN: map[uint32]bool{}}
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	for k, v := range map[string]string{
		"User-Agent": "curl/8", "X-Visitor-UA": h2ChromeUA,
		"X-Visitor-IP": "2001:db8::8", "X-Visitor-JA4": "ja4-from-edge",
		"X-Visitor-ASN": "AS15169", "X-Visitor-Org": "Example", "X-Visitor-Country": "DE",
		"X-Visitor-Usage": "Residential", "X-Visitor-Connection": "Cellular",
		"X-Visitor-Referer": "https://search.example/", "X-Visitor-Proto": "https",
	} {
		r.Header.Set(k, v)
	}
	s := g.extract(r)
	if s.IPStr != "2001:db8::8" || s.UA != h2ChromeUA || s.UAKind != UABrowser || s.JA4 != "ja4-from-edge" || s.ASN != 15169 || s.Country != "DE" || s.ASNOrg != "Example" || s.UsageType != "residential" || s.ConnType != "cellular" || s.Referer != "https://search.example/" || !g.secureReq(r) {
		t.Fatalf("custom extraction: %+v", s)
	}
	before := s.HTTPFP
	r.Header.Set("Accept", "ignored-original-header")
	if g.extract(r).HTTPFP != before {
		t.Fatal("original Accept affected remapped fingerprint")
	}
	r.Header.Set("X-Visitor-Accept", "text/html")
	if g.extract(r).HTTPFP == before {
		t.Fatal("custom Accept not fingerprinted")
	}
	r.Header.Del("X-Visitor-Country")
	r.Header.Set("X-Visitor-Fallback", "FR")
	if g.extract(r).Country != "FR" {
		t.Fatal("custom country fallback ignored")
	}
	p.Headers.UserAgent = ""
	g.cfg = NewConfig(p)
	if g.extract(r).UA != "" {
		t.Fatal("empty UA header name must disable reading")
	}
}

func TestTrustedIPsUseConfiguredResolver(t *testing.T) {
	p := DefaultParams()
	p.Headers.IP = "X-Visitor-IP"
	p.Headers.ForwardedFor = "X-Chain"
	p.Headers.TrustedProxyCount = 1
	p.TrustedIPs = []string{"2001:db8::8", "203.0.113.8"}
	g := &Guard{cfg: NewConfig(p)}
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.Header.Set("X-Real-IP", "2001:db8::8")
	if g.shouldSkip(r) {
		t.Fatal("unconfigured header bypassed guard")
	}
	r.Header.Set("X-Visitor-IP", "2001:db8::8")
	if !g.shouldSkip(r) {
		t.Fatal("custom IPv6 whitelist not honored")
	}
	r.Header.Del("X-Visitor-IP")
	r.Header.Set("X-Chain", "203.0.113.8, 192.0.2.1")
	if !g.shouldSkip(r) {
		t.Fatal("configured XFF trust count ignored")
	}
	r.Header.Set("X-Chain", "192.0.2.99, 203.0.113.8")
	if g.shouldSkip(r) {
		t.Fatal("wrong XFF entry trusted")
	}
}

func TestFileHeaderOverridesAndReload(t *testing.T) {
	g, path, _ := reloadFixture(t, `{"headers":{"user_agent":"X-UA","country":"X-Country","ip":"X-IP","cloudflare":"X-CF"}}`, func(c *Config) { c.Headers.ASN = "X-App-ASN" })
	cur, release := g.acquire()
	if cur.cfg.Headers.UserAgent != "X-UA" || cur.cfg.Headers.Country != "X-Country" || cur.cfg.Headers.Cloudflare != "X-CF" {
		t.Fatal("initial headers not applied")
	}
	release()
	writeReloadFile(t, path, `{"headers":{"user_agent":"X-UA-2","country":"","asn":"X-File-ASN"}}`)
	g.reloader.check()
	cur, release = g.acquire()
	if cur.cfg.Headers.UserAgent != "X-UA-2" || cur.cfg.Headers.Country != "" || cur.cfg.Headers.IP != "X-Real-IP" || cur.cfg.Headers.Cloudflare != "CF-Ray" || cur.cfg.Headers.ASN != "X-App-ASN" {
		t.Fatalf("reload headers: %+v", cur.cfg.Headers)
	}
	release()
	writeReloadFile(t, path, `{"headers":{"user_agent":"Bad Header"}}`)
	g.reloader.check()
	cur, release = g.acquire()
	if cur.cfg.Headers.UserAgent != "X-UA-2" {
		t.Fatal("invalid reload applied")
	}
	release()
}

func TestHeaderFileValidation(t *testing.T) {
	for _, data := range []string{`{"headers":{"unknown":"X"}}`, `{"headers":{"ip":null}}`, `{"headers":{"trusted_proxy_count":-1}}`, `{"headers":{"asn":"bad\r\nheader"}}`} {
		if _, err := LoadParamsFile(paramsFileForTest(t, data)); err == nil {
			t.Fatalf("accepted %s", data)
		}
	}
	p, err := LoadParamsFile(paramsFileForTest(t, `{"cloudflare_header":"X-Legacy","headers":{"cloudflare":"CF-Ray"}}`))
	if err != nil || NewConfig(p).Headers.Cloudflare != "CF-Ray" {
		t.Fatal("nested CF setting must win", err)
	}
}

func TestConfiguredReferrerRestorationAndSecureCookie(t *testing.T) {
	p := DefaultParams()
	p.Headers.Referer = "X-Original-Referer"
	p.Headers.ForwardedProto = "X-Original-Scheme"
	g := &Guard{cfg: NewConfig(p)}
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.Header.Set("X-Original-Referer", "https://search.example/result")
	r.Header.Set("X-Original-Scheme", "https")
	w := httptest.NewRecorder()
	g.saveOrigReferer(w, r, g.secureReq(r))
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatal("custom scheme not used for secure cookie")
	}
	next := httptest.NewRequest("GET", "http://example.test/", nil)
	next.AddCookie(cookies[0])
	next.Header.Set("X-Original-Referer", "https://example.test/")
	ref, ok := g.restoreOrigReferer(httptest.NewRecorder(), next, false)
	if !ok || ref != "https://search.example/result" || next.Referer() != ref || next.Header.Get("X-Original-Referer") != ref {
		t.Fatal("referrer was not restored to app and configured source")
	}
}
