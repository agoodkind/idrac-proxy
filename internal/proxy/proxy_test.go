package proxy

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/agoodkind/idrac-proxy/internal/access"
)

type stubVerifier struct {
	claims *access.Claims
	err    error
}

func (s stubVerifier) Verify(
	_ context.Context,
	rawToken string,
	expectedAudience string,
) (*access.Claims, error) {
	if rawToken == "" {
		return nil, access.ErrMissingToken
	}

	if s.err != nil {
		return nil, s.err
	}

	if expectedAudience != "aud-r640" {
		return nil, access.ErrAudienceMismatch
	}

	return s.claims, nil
}

func TestServerRoutingAndAuth(t *testing.T) {
	var gotAuth string
	var gotCFHeader string
	backend := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotCFHeader = r.Header.Get("Cf-Access-Jwt-Assertion")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("idrac-ok"))
		}),
	)
	defer backend.Close()

	t.Setenv("TEST_R640_IDRAC_PASSWORD", "test-secret")
	cfg := Config{
		TeamDomain: "goodkind.cloudflareaccess.com",
		Targets: []TargetConfig{
			{
				PublicHost:  "collingwood-r640-1-idrac.infra.goodkind.io",
				UpstreamURL: backend.URL,
				Audience:    "aud-r640",
				Username:    "root",
				PasswordEnv: "TEST_R640_IDRAC_PASSWORD",
			},
		},
	}

	srv, err := NewServer(
		cfg,
		stubVerifier{
			claims: &access.Claims{Email: "alex@goodkind.io"},
		},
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

	// Unknown host returns 404.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://unknown.infra.goodkind.io/", nil)
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown host status = %d, want 404", rec.Code)
	}

	// Missing JWT returns 401.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(
		http.MethodGet,
		"http://collingwood-r640-1-idrac.infra.goodkind.io/redfish/v1/",
		nil,
	)
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing JWT status = %d, want 401", rec.Code)
	}

	// Valid JWT proxies with Basic auth and strips Cf-Access-Jwt-Assertion.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(
		http.MethodGet,
		"http://collingwood-r640-1-idrac.infra.goodkind.io/redfish/v1/",
		nil,
	)
	req.Header.Set("Cf-Access-Jwt-Assertion", "valid.jwt.token")
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid JWT status = %d, want 200", rec.Code)
	}

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("root:test-secret"))
	if gotAuth != wantAuth {
		t.Fatalf("upstream Authorization = %q, want %q", gotAuth, wantAuth)
	}

	if gotCFHeader != "" {
		t.Fatalf("expected Cf-Access-Jwt-Assertion to be stripped, got %q", gotCFHeader)
	}
}
