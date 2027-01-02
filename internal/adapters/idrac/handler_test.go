package idrac

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/agoodkind/idrac-proxy/internal/core"
)

type stubVerifier struct {
	claims *core.Claims
	err    error
}

func (s stubVerifier) Verify(
	_ context.Context,
	rawToken string,
	expectedAudience string,
) (*core.Claims, error) {
	if rawToken == "" {
		return nil, core.ErrMissingToken
	}

	if s.err != nil {
		return nil, s.err
	}

	if expectedAudience != "aud-r640" && expectedAudience != "aud-xr11" {
		return nil, core.ErrAudienceMismatch
	}

	return s.claims, nil
}

type fakeClock struct {
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	return c.now
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}

	return parsed
}

func TestServerBootstrapAndRewrites(t *testing.T) {
	var sessionCalls int
	var gotUserHeader string
	var gotOrigin string
	var gotReferer string
	var gotAuth string
	var gotCFHeader string

	backend := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == sessionRequestPath && r.Method == http.MethodPost {
				sessionCalls++
				gotUserHeader = r.Header.Get("user")
				http.SetCookie(
					w,
					&http.Cookie{
						Name:     core.SessionCookieName(),
						Value:    "sess-token-1",
						Path:     "/",
						Domain:   "idrac.r640.management.collingwood.goodkind.io",
						Secure:   true,
						HttpOnly: true,
					},
				)
				w.Header().Set("XSRF-TOKEN", "xsrf-abc")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"authResult":0}`))

				return
			}

			gotOrigin = r.Header.Get("Origin")
			gotReferer = r.Header.Get("Referer")
			gotAuth = r.Header.Get("Authorization")
			gotCFHeader = r.Header.Get("Cf-Access-Jwt-Assertion")

			if r.URL.Path == "/redirect-test" {
				w.Header().Set("Location", "http://"+r.Host+"/restgui/index.html?ok=1")
				w.Header().Add(
					"Set-Cookie",
					"-http-session-=newval; Path=/; Domain="+r.Host+"; Secure",
				)
				w.WriteHeader(http.StatusFound)

				return
			}

			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("idrac-ok"))
		}),
	)
	defer backend.Close()

	clock := &fakeClock{now: time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)}
	targets := map[string]core.Target{
		"collingwood-r640-1-idrac.infra.goodkind.io": {
			PublicHost: "collingwood-r640-1-idrac.infra.goodkind.io",
			Upstream:   mustParseURL(t, backend.URL),
			Audience:   "aud-r640",
			Username:   "root",
			Credential: "aaa",
			UIFlavor:   core.UIFlavorLegacy,
		},
	}

	srv, err := NewServer(
		targets,
		stubVerifier{claims: &core.Claims{Email: "alex@goodkind.io"}},
		NewSessionClient(backend.Client().Transport, clock),
		clock,
		nil,
	)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	// Health check succeeds without auth.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", rec.Code)
	}

	// GET / bootstraps iDRAC9 web session and redirects to /restgui/index.html?<xsrf>.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(
		http.MethodGet,
		"http://collingwood-r640-1-idrac.infra.goodkind.io/",
		nil,
	)
	req.Header.Set("Cf-Access-Jwt-Assertion", "valid.jwt.token")
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("bootstrap status = %d, want 302", rec.Code)
	}

	if got := rec.Header().Get("Location"); got != "/restgui/index.html?xsrf-abc" {
		t.Fatalf("bootstrap Location = %q, want /restgui/index.html?xsrf-abc", got)
	}

	if gotUserHeader != `"root"` {
		t.Fatalf("legacy session user header = %q, want \"root\"", gotUserHeader)
	}

	if sessionCalls != 1 {
		t.Fatalf("sessionCalls = %d, want 1", sessionCalls)
	}

	// Second bootstrap reuses cached session before expiry.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(
		http.MethodGet,
		"http://collingwood-r640-1-idrac.infra.goodkind.io/restgui/start.html",
		nil,
	)
	req.Header.Set("Cf-Access-Jwt-Assertion", "valid.jwt.token")
	srv.ServeHTTP(rec, req)
	if sessionCalls != 1 {
		t.Fatalf("expected cached session reuse, got sessionCalls = %d", sessionCalls)
	}

	// Upstream redirect Location and Set-Cookie Domain are rewritten; Origin/Referer rewritten.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(
		http.MethodGet,
		"http://collingwood-r640-1-idrac.infra.goodkind.io/redirect-test",
		nil,
	)
	req.Header.Set("Cf-Access-Jwt-Assertion", "valid.jwt.token")
	req.Header.Set("Origin", "https://collingwood-r640-1-idrac.infra.goodkind.io")
	req.Header.Set(
		"Referer",
		"https://collingwood-r640-1-idrac.infra.goodkind.io/restgui/index.html",
	)
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("redirect status = %d, want 302", rec.Code)
	}

	wantLoc := "https://collingwood-r640-1-idrac.infra.goodkind.io/restgui/index.html?ok=1"
	if got := rec.Header().Get("Location"); got != wantLoc {
		t.Fatalf("rewritten Location = %q, want %q", got, wantLoc)
	}

	if strings.Contains(strings.ToLower(rec.Header().Get("Set-Cookie")), "domain=") {
		t.Fatalf(
			"expected Set-Cookie Domain to be stripped, got %q",
			rec.Header().Get("Set-Cookie"),
		)
	}

	if gotOrigin != backend.URL {
		t.Fatalf("upstream Origin = %q, want %q", gotOrigin, backend.URL)
	}

	if gotReferer != backend.URL+"/restgui/index.html" {
		t.Fatalf("upstream Referer = %q, want %q", gotReferer, backend.URL+"/restgui/index.html")
	}

	if gotAuth != "" {
		t.Fatalf("expected empty Authorization on non-redfish path, got %q", gotAuth)
	}

	if gotCFHeader != "" {
		t.Fatalf("expected Cf-Access-Jwt-Assertion stripped, got %q", gotCFHeader)
	}

	// Redfish API path receives Basic auth.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(
		http.MethodGet,
		"http://collingwood-r640-1-idrac.infra.goodkind.io/redfish/v1/",
		nil,
	)
	req.Header.Set("Cf-Access-Jwt-Assertion", "valid.jwt.token")
	srv.ServeHTTP(rec, req)
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("root:aaa"))
	if gotAuth != wantAuth {
		t.Fatalf("redfish Authorization = %q, want %q", gotAuth, wantAuth)
	}
}

func TestAngularSessionIssuer(t *testing.T) {
	var gotAuth string
	var gotOAuthFlow string
	backend := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotOAuthFlow = r.Header.Get("X-OAuth-Flow")
			http.SetCookie(
				w,
				&http.Cookie{
					Name:  core.SessionCookieName(),
					Value: "xr11-sess",
					Path:  "/",
				},
			)
			w.Header().Set("XSRF-TOKEN", "xr11-xsrf")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"authResult":0}`))
		}),
	)
	defer backend.Close()

	clock := &fakeClock{now: time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)}
	issuer := NewSessionClient(backend.Client().Transport, clock)
	sess, err := issuer.IssueSession(
		context.Background(),
		core.Target{
			PublicHost: "collingwood-xr11-1-idrac.infra.goodkind.io",
			Upstream:   mustParseURL(t, backend.URL),
			Audience:   "aud-xr11",
			Username:   "root",
			Credential: "bbb",
			UIFlavor:   core.UIFlavorAngular,
		},
	)
	if err != nil {
		t.Fatalf("IssueSession angular failed: %v", err)
	}

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("root:bbb"))
	if gotAuth != wantAuth {
		t.Fatalf("angular Authorization = %q, want %q", gotAuth, wantAuth)
	}

	if gotOAuthFlow != "0" {
		t.Fatalf("angular X-OAuth-Flow = %q, want 0", gotOAuthFlow)
	}

	if sess.CookieValue != "xr11-sess" || sess.XSRFToken != "xr11-xsrf" {
		t.Fatalf("unexpected session: %+v", sess)
	}
}
