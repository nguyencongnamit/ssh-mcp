package console

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// AccessVerifier lets an identity-aware proxy in front of the console
// (Cloudflare Access) stand in for Basic auth: every request must carry
// the proxy's signed assertion (header Cf-Access-Jwt-Assertion, or the
// CF_Authorization cookie), and the console verifies it itself, so a
// request that reaches the listener some other way is refused.
//
// The assertion is an RS256 JWT. It must be signed by a key from the
// team's certificate endpoint, be issued by the team domain, name the
// application's audience tag, be within its validity window, and carry
// an email on the allowed list (when one is set).
type AccessVerifier struct {
	// TeamDomain is the team's domain, e.g. example.cloudflareaccess.com.
	TeamDomain string
	// AUD is the application's audience tag.
	AUD string
	// Emails, when set, are the only accepted identities (case ignored).
	Emails []string
	// CertsURL overrides https://<TeamDomain>/cdn-cgi/access/certs (tests).
	CertsURL string
	Client   *http.Client
	Now      func() time.Time

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

const (
	accessHeader  = "Cf-Access-Jwt-Assertion"
	accessCookie  = "CF_Authorization"
	accessSkew    = 60 * time.Second
	keysMaxAge    = time.Hour
	keysMinReload = 30 * time.Second
)

// Validate checks the configuration.
func (v *AccessVerifier) Validate() error {
	switch {
	case v.TeamDomain == "" || strings.ContainsAny(v.TeamDomain, "/: "):
		return errors.New("console.access.team_domain must be a host name, e.g. example.cloudflareaccess.com")
	case v.AUD == "":
		return errors.New("console.access.aud is required (the application's audience tag)")
	}
	return nil
}

func (v *AccessVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// User returns the verified email of the request's assertion.
func (v *AccessVerifier) User(r *http.Request) (string, error) {
	tok := r.Header.Get(accessHeader)
	if tok == "" {
		if c, err := r.Cookie(accessCookie); err == nil {
			tok = c.Value
		}
	}
	if tok == "" {
		return "", errors.New("no access assertion")
	}
	return v.Verify(r.Context(), tok)
}

// Verify checks one assertion and returns its email.
func (v *AccessVerifier) Verify(ctx context.Context, tok string) (string, error) {
	if len(tok) > 16<<10 {
		return "", errors.New("assertion too large")
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed assertion")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSeg(parts[0], &hdr); err != nil {
		return "", err
	}
	if hdr.Alg != "RS256" {
		return "", fmt.Errorf("assertion algorithm %q refused", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("malformed signature")
	}
	key, err := v.key(ctx, hdr.Kid)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return "", errors.New("assertion signature invalid")
	}
	var cl struct {
		Iss   string          `json:"iss"`
		Aud   json.RawMessage `json:"aud"`
		Exp   int64           `json:"exp"`
		Nbf   int64           `json:"nbf"`
		Email string          `json:"email"`
	}
	if err := decodeSeg(parts[1], &cl); err != nil {
		return "", err
	}
	var auds []string
	if err := json.Unmarshal(cl.Aud, &auds); err != nil {
		var one string
		if json.Unmarshal(cl.Aud, &one) != nil {
			return "", errors.New("assertion audience malformed")
		}
		auds = []string{one}
	}
	now := v.now()
	switch {
	case cl.Iss != "https://"+v.TeamDomain:
		return "", errors.New("assertion issuer is not this team")
	case !slices.Contains(auds, v.AUD):
		return "", errors.New("assertion is for another application")
	case cl.Exp == 0 || now.After(time.Unix(cl.Exp, 0).Add(accessSkew)):
		return "", errors.New("assertion expired")
	case cl.Nbf != 0 && now.Add(accessSkew).Before(time.Unix(cl.Nbf, 0)):
		return "", errors.New("assertion not yet valid")
	case cl.Email == "":
		return "", errors.New("assertion carries no email")
	case len(v.Emails) > 0 && !slices.ContainsFunc(v.Emails, func(e string) bool { return strings.EqualFold(e, cl.Email) }):
		return "", errors.New("identity is not allowed on this console")
	}
	return strings.ToLower(cl.Email), nil
}

func decodeSeg(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errors.New("malformed assertion")
	}
	if err := json.Unmarshal(b, v); err != nil {
		return errors.New("malformed assertion")
	}
	return nil
}

// key returns the signing key kid, reloading the team's keys when they are
// old or the kid is unknown (at most every keysMinReload).
func (v *AccessVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	k, ok := v.keys[kid]
	if ok && now.Sub(v.fetched) < keysMaxAge {
		return k, nil
	}
	if now.Sub(v.fetched) >= keysMinReload {
		keys, err := v.fetch(ctx)
		if err == nil {
			v.keys, v.fetched = keys, now
		} else if v.keys == nil {
			return nil, err
		}
	}
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("assertion signed by an unknown key")
}

func (v *AccessVerifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	u := v.CertsURL
	if u == "" {
		u = "https://" + v.TeamDomain + "/cdn-cgi/access/certs"
	}
	cl := v.Client
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Second}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("access keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("access keys: HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("access keys: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) > 4 {
			continue
		}
		pk := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pk.N.BitLen() < 2048 {
			continue
		}
		keys[k.Kid] = pk
	}
	if len(keys) == 0 {
		return nil, errors.New("access keys: none usable")
	}
	return keys, nil
}

type userKey struct{}

// actor is the audit identity of the request's console user.
func (c *Console) actor(ctx context.Context) string {
	if u, ok := ctx.Value(userKey{}).(string); ok && u != "" {
		return "console:" + u
	}
	return "console:" + c.User
}
