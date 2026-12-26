package console

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type accessBed struct {
	key, other *rsa.PrivateKey
	srv        *httptest.Server
	fetches    int
}

func newAccessBed(t *testing.T) *accessBed {
	t.Helper()
	b := &accessBed{}
	var err error
	if b.key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if b.other, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b.fetches++
		enc := base64.RawURLEncoding
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": "k1", "kty": "RSA", "alg": "RS256",
			"n": enc.EncodeToString(b.key.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(b.key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func signJWT(t *testing.T, k *rsa.PrivateKey, hdr, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		js, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(js)
	}
	in := enc(hdr) + "." + enc(claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestAccessVerifier(t *testing.T) {
	b := newAccessBed(t)
	now := time.Unix(1_800_000_000, 0)
	v := &AccessVerifier{TeamDomain: "team.example.test", AUD: "aud-1", Emails: []string{"Owner@example.test"},
		CertsURL: b.srv.URL, Now: func() time.Time { return now }}
	good := map[string]any{"iss": "https://team.example.test", "aud": []string{"aud-1"}, "exp": now.Add(time.Hour).Unix(),
		"nbf": now.Add(-time.Minute).Unix(), "email": "owner@example.test"}
	with := func(k string, val any) map[string]any {
		c := map[string]any{}
		for kk, vv := range good {
			c[kk] = vv
		}
		if val == nil {
			delete(c, k)
		} else {
			c[k] = val
		}
		return c
	}
	hdr := map[string]any{"alg": "RS256", "kid": "k1"}
	ctx := context.Background()

	if u, err := v.Verify(ctx, signJWT(t, b.key, hdr, good)); err != nil || u != "owner@example.test" {
		t.Fatalf("good assertion: %q %v", u, err)
	}
	if u, err := v.Verify(ctx, signJWT(t, b.key, hdr, with("aud", "aud-1"))); err != nil || u == "" {
		t.Fatalf("string audience: %v", err)
	}
	bad := map[string]string{
		"another application":  signJWT(t, b.key, hdr, with("aud", []string{"aud-2"})),
		"issuer":               signJWT(t, b.key, hdr, with("iss", "https://evil.example.test")),
		"expired":              signJWT(t, b.key, hdr, with("exp", now.Add(-2*time.Minute).Unix())),
		"not yet valid":        signJWT(t, b.key, hdr, with("nbf", now.Add(5*time.Minute).Unix())),
		"not allowed":          signJWT(t, b.key, hdr, with("email", "someone@example.test")),
		"no email":             signJWT(t, b.key, hdr, with("email", nil)),
		"signature invalid":    signJWT(t, b.other, hdr, good),
		"unknown key":          signJWT(t, b.key, map[string]any{"alg": "RS256", "kid": "k9"}, good),
		"algorithm":            signJWT(t, b.key, map[string]any{"alg": "none", "kid": "k1"}, good),
		"malformed":            "a.b",
		"malformed signature!": strings.TrimSuffix(signJWT(t, b.key, hdr, good), "A") + "!!",
	}
	for want, tok := range bad {
		if _, err := v.Verify(ctx, tok); err == nil {
			t.Errorf("%s: accepted", want)
		}
	}
	// Unknown kids reload the keys at most every keysMinReload.
	if b.fetches > 2 {
		t.Errorf("keys fetched %d times", b.fetches)
	}
}

func TestConsoleAccessAuth(t *testing.T) {
	b := newAccessBed(t)
	ts, _ := setupWith(t, func(c *Console) {
		c.User, c.PasswordHash = "", ""
		c.Access = &AccessVerifier{TeamDomain: "team.example.test", AUD: "aud-1", CertsURL: b.srv.URL}
	})
	tok := signJWT(t, b.key, map[string]any{"alg": "RS256", "kid": "k1"}, map[string]any{
		"iss": "https://team.example.test", "aud": []string{"aud-1"}, "exp": time.Now().Add(time.Hour).Unix(), "email": "owner@example.test"})

	get := func(set func(*http.Request)) *http.Response {
		r, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
		set(r)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if w := get(func(*http.Request) {}); w.StatusCode != http.StatusForbidden || w.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("no assertion: %d, challenge %q (want 403, no Basic prompt)", w.StatusCode, w.Header.Get("WWW-Authenticate"))
	}
	if w := get(func(r *http.Request) { r.SetBasicAuth("admin", "x") }); w.StatusCode != http.StatusForbidden {
		t.Fatalf("Basic auth must not work in access mode: %d", w.StatusCode)
	}
	if w := get(func(r *http.Request) { r.Header.Set(accessHeader, tok) }); w.StatusCode != http.StatusOK {
		t.Fatalf("header assertion: %d", w.StatusCode)
	}
	if w := get(func(r *http.Request) { r.AddCookie(&http.Cookie{Name: accessCookie, Value: tok}) }); w.StatusCode != http.StatusOK {
		t.Fatalf("cookie assertion: %d", w.StatusCode)
	}
}
