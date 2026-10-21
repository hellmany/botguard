package botguard

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

func TestChallengeClientFailureModes(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is needed for the challenge JavaScript regression tests")
	}
	if out, err := exec.Command(node, "challenge_client_test.cjs", ".").CombinedOutput(); err != nil {
		t.Fatalf("challenge client: %v\n%s", err, out)
	}
}

func TestChallengeFallbackMiddleware(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		captcha     bool
		want        string
	}{
		{"automatic", "", false, "crypto.subtle.digest"},
		{"fallback", "?_bg_check=checkbox", false, "Verify you are human"},
		{"captcha is not downgraded", "?_bg_check=checkbox", true, "captcha"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultParams()
			p.Secret = "0123456789abcdef0123456789abcdef"
			p.Enforce = true
			p.CheckboxAt = 6
			p.CaptchaAt = 0
			if tc.captcha {
				p.CaptchaAt = 0.1
			}
			g, err := New(nil, NewConfig(p))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("GET", "https://example.com/post/12"+tc.query, nil)
			req.RemoteAddr = "194.61.120.25:12345"
			req.Header.Set("X-Real-IP", "194.61.120.25")
			req.Header.Set("X-Usertype", "hosting")
			req.Header.Set("User-Agent", "curl/8.0")
			w := httptest.NewRecorder()
			g.HTTPMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("challenge reached app") })).ServeHTTP(w, req)
			if !strings.Contains(w.Body.String(), tc.want) {
				t.Fatalf("expected %q, status=%d body=%s", tc.want, w.Code, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store, no-cache, must-revalidate" {
				t.Error("challenge must not be cached")
			}
		})
	}
}
