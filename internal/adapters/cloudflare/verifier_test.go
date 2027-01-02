package cloudflare

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/agoodkind/idrac-proxy/internal/core"
)

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time {
	return c.now
}

func generateTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	return key
}

func serveTestJWKS(t *testing.T, kid string, pub *rsa.PublicKey) *httptest.Server {
	t.Helper()
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	payload := jwksResponse{
		Keys: []jwkKey{
			{
				KeyID:     kid,
				KeyType:   "RSA",
				Algorithm: "RS256",
				Modulus:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				Exponent:  base64.RawURLEncoding.EncodeToString(eBytes),
			},
		},
	}

	return httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(payload)
		}),
	)
}

func signTestJWT(t *testing.T, kid string, key *rsa.PrivateKey, claims core.Claims) string {
	t.Helper()
	headerBytes, err := json.Marshal(jwtHeader{
		Algorithm: "RS256",
		KeyID:     kid,
	})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}

	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}

	hEnc := base64.RawURLEncoding.EncodeToString(headerBytes)
	pEnc := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := hEnc + "." + pEnc
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifySuccessAndErrors(t *testing.T) {
	priv := generateTestKey(t)
	otherPriv := generateTestKey(t)
	srv := serveTestJWKS(t, "test-kid-1", &priv.PublicKey)
	defer srv.Close()

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	verifier := NewVerifier("goodkind.cloudflareaccess.com", srv.Client(), fixedClock{now: now})
	verifier.certsURL = srv.URL

	validClaims := core.Claims{
		Email:     "alex@goodkind.io",
		Subject:   "user-1",
		Issuer:    "https://goodkind.cloudflareaccess.com",
		Audiences: []string{"aud-r640"},
		ExpiresAt: now.Add(1 * time.Hour).Unix(),
		NotBefore: now.Add(-1 * time.Minute).Unix(),
	}

	validToken := signTestJWT(t, "test-kid-1", priv, validClaims)
	got, err := verifier.Verify(context.Background(), validToken, "aud-r640")
	if err != nil {
		t.Fatalf("expected valid token to succeed, got: %v", err)
	}

	if got.Email != "alex@goodkind.io" {
		t.Fatalf("got email %q, want alex@goodkind.io", got.Email)
	}

	if _, err := verifier.Verify(context.Background(), validToken, "aud-xr11"); !errors.Is(
		err,
		core.ErrAudienceMismatch,
	) {
		t.Fatalf("expected ErrAudienceMismatch, got: %v", err)
	}

	expiredClaims := validClaims
	expiredClaims.ExpiresAt = now.Add(-1 * time.Minute).Unix()
	expiredToken := signTestJWT(t, "test-kid-1", priv, expiredClaims)
	if _, err := verifier.Verify(context.Background(), expiredToken, "aud-r640"); !errors.Is(
		err,
		core.ErrTokenExpired,
	) {
		t.Fatalf("expected ErrTokenExpired, got: %v", err)
	}

	badSigToken := signTestJWT(t, "test-kid-1", otherPriv, validClaims)
	if _, err := verifier.Verify(context.Background(), badSigToken, "aud-r640"); !errors.Is(
		err,
		core.ErrInvalidToken,
	) {
		t.Fatalf("expected ErrInvalidToken for bad signature, got: %v", err)
	}

	if _, err := verifier.Verify(context.Background(), "", "aud-r640"); !errors.Is(
		err,
		core.ErrMissingToken,
	) {
		t.Fatalf("expected ErrMissingToken, got: %v", err)
	}
}
