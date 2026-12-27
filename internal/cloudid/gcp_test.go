package cloudid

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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
)

func jwks(kid string, k *rsa.PublicKey) []byte {
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
		"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())}}})
	return b
}

func mint(t *testing.T, k *rsa.PrivateKey, hdr, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestGCPVerify(t *testing.T) {
	google, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "jwks.json")
	_ = os.WriteFile(file, jwks("k1", &google.PublicKey), 0o644)
	const aud = "https://agents.example.internal:8445"
	v, err := LoadGCPVerifier(aud, []string{"web-prod"}, file)
	if err != nil {
		t.Fatal(err)
	}
	v.Now = func() time.Time { return now }
	claims := func(mod func(m map[string]any, ce map[string]any)) map[string]any {
		ce := map[string]any{"project_id": "web-prod", "project_number": 1234, "zone": "asia-southeast1-b", "instance_id": "4711000000000000001",
			"instance_name": "web-1", "instance_creation_timestamp": 1}
		m := map[string]any{"iss": "https://accounts.google.com", "aud": aud, "azp": "1", "sub": "1", "iat": now.Add(-time.Minute).Unix(),
			"exp": now.Add(59 * time.Minute).Unix(), "google": map[string]any{"compute_engine": ce}}
		if mod != nil {
			mod(m, ce)
		}
		return m
	}
	hdr := map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}
	id := func(tok string) *agentproto.Identity { return &agentproto.Identity{Kind: KindGCP, Document: tok} }

	label, err := v.Verify("4711000000000000001", id(mint(t, google, hdr, claims(nil))))
	if err != nil || label != "gcp:web-prod/asia-southeast1-b/4711000000000000001" {
		t.Fatalf("good token: %q %v", label, err)
	}
	if _, err := v.Verify("web-1", id(mint(t, google, hdr, claims(nil)))); err != nil {
		t.Errorf("instance name with pinned projects: %v", err)
	}
	for name, c := range map[string]struct {
		host string
		tok  string
		want string
	}{
		"other signer": {"web-1", mint(t, other, hdr, claims(nil)), "not Google's"},
		"unknown kid":  {"web-1", mint(t, google, map[string]any{"alg": "RS256", "kid": "k9"}, claims(nil)), "does not list"},
		"alg none":     {"web-1", mint(t, google, map[string]any{"alg": "none", "kid": "k1"}, claims(nil)), "RS256"},
		"audience":     {"web-1", mint(t, google, hdr, claims(func(m, _ map[string]any) { m["aud"] = "https://elsewhere.example" })), "not this server"},
		"issuer":       {"web-1", mint(t, google, hdr, claims(func(m, _ map[string]any) { m["iss"] = "https://evil.example" })), "issuer"},
		"expired":      {"web-1", mint(t, google, hdr, claims(func(m, _ map[string]any) { m["exp"] = now.Unix() })), "expired"},
		"stale":        {"web-1", mint(t, google, hdr, claims(func(m, _ map[string]any) { m["iat"] = now.Add(-30 * time.Minute).Unix() })), "not fresh"},
		"future":       {"web-1", mint(t, google, hdr, claims(func(m, _ map[string]any) { m["iat"] = now.Add(5 * time.Minute).Unix() })), "not fresh"},
		"project":      {"web-1", mint(t, google, hdr, claims(func(_, ce map[string]any) { ce["project_id"] = "other" })), "not accepted"},
		"other host":   {"web-2", mint(t, google, hdr, claims(nil)), "not \"web-2\""},
		"format":       {"web-1", mint(t, google, hdr, claims(func(m, _ map[string]any) { delete(m, "google") })), "format=full"},
		"tampered":     {"web-1", strings.Replace(mint(t, google, hdr, claims(nil)), ".", ".e30", 1), "not Google's"},
		"not a token":  {"web-1", "x.y", "malformed"},
	} {
		if _, err := v.Verify(c.host, id(c.tok)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
	}
	// Without pinned projects, only the instance ID names a host.
	v.Projects = nil
	if _, err := v.Verify("web-1", id(mint(t, google, hdr, claims(nil)))); err == nil {
		t.Error("instance name accepted without pinned projects")
	}
	if _, err := v.Verify("x", &agentproto.Identity{Kind: KindEC2}); err == nil {
		t.Error("wrong kind")
	}
	if _, err := LoadGCPVerifier("http://plain", nil, file); err == nil {
		t.Error("http audience")
	}
}

func TestJWKSCache(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits > 1 {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
		_, _ = w.Write(jwks("k1", &k.PublicKey))
	}))
	defer srv.Close()
	c := &jwksCache{url: srv.URL, client: srv.Client()}
	keys, err := c.get(context.Background())
	if err != nil || keys["k1"] == nil {
		t.Fatalf("%v %v", keys, err)
	}
	c.until = time.Time{} // expired: refetch fails, the last good set stays
	if keys, err := c.get(context.Background()); err != nil || keys["k1"] == nil || hits != 2 {
		t.Fatalf("stale fallback: %v %v hits=%d", keys, err, hits)
	}
	if _, err := parseJWKS([]byte(`{"keys":[{"kty":"RSA","kid":"s","n":"AQAB","e":"AQAB"}]}`)); err == nil {
		t.Error("short key accepted")
	}
}

func TestFetchGCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" || r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/identity" ||
			r.URL.Query().Get("audience") != "https://agents.example.internal:8445" || r.URL.Query().Get("format") != "full" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Metadata-Flavor", "Google")
		_, _ = w.Write([]byte("aaa.bbb.ccc"))
	}))
	defer srv.Close()
	id := fetchGCP(context.Background(), srv.URL, "https://agents.example.internal:8445")
	if id == nil || id.Kind != KindGCP || id.Document != "aaa.bbb.ccc" {
		t.Fatalf("%+v", id)
	}
	// Not a GCE metadata server (no Metadata-Flavor answer): nothing.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("aaa.bbb.ccc")) }))
	defer plain.Close()
	if id := fetchGCP(context.Background(), plain.URL, "https://x"); id != nil {
		t.Fatalf("non-GCE answer accepted: %+v", id)
	}
	if v := (Verifiers{}); true {
		if _, err := v.Verify("h", &agentproto.Identity{Kind: KindGCP}); err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Errorf("dispatch: %v", err)
		}
	}
}
