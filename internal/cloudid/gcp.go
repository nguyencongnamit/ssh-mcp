package cloudid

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
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
)

// KindGCP is a Compute Engine instance identity token: a JWT, RS256-signed
// by Google, whose audience is the agent's server URL (format "full", so
// it names the project, zone and instance).
const KindGCP = "gcp"

// GoogleJWKS is where Google publishes the keys that sign identity tokens.
const GoogleJWKS = "https://www.googleapis.com/oauth2/v3/certs"

// maxTokenAge bounds how old a token may be when it is presented: the
// agent fetches a fresh one for every enrolment.
const maxTokenAge = 10 * time.Minute

// GCPVerifier checks Compute Engine instance identity tokens.
type GCPVerifier struct {
	// Audience is the exact URL agents use for the server (their
	// "server"); a token minted for anything else is refused.
	Audience string
	// Projects, when set, are the only project IDs accepted.
	Projects []string
	// Keys returns the current signing keys by key ID (FetchJWKS or a
	// file, see LoadGCPVerifier).
	Keys func(ctx context.Context) (map[string]*rsa.PublicKey, error)
	Now  func() time.Time
}

// LoadGCPVerifier builds a verifier. With keysFile empty the keys come
// from Google's JWKS endpoint (cached as long as it says, at most a day);
// otherwise from that JWKS file, for a server without that egress (the
// operator refreshes it: Google rotates its keys every few weeks).
func LoadGCPVerifier(audience string, projects []string, keysFile string) (*GCPVerifier, error) {
	if !strings.HasPrefix(audience, "https://") {
		return nil, errors.New("gcp audience must be the https:// URL agents use for the server")
	}
	v := &GCPVerifier{Audience: audience, Projects: projects}
	if keysFile == "" {
		c := &jwksCache{url: GoogleJWKS}
		v.Keys = c.get
		return v, nil
	}
	b, err := os.ReadFile(keysFile)
	if err != nil {
		return nil, err
	}
	keys, err := parseJWKS(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keysFile, err)
	}
	v.Keys = func(context.Context) (map[string]*rsa.PublicKey, error) { return keys, nil }
	return v, nil
}

type gcpClaims struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	Exp    int64  `json:"exp"`
	Iat    int64  `json:"iat"`
	Google struct {
		ComputeEngine struct {
			ProjectID    string `json:"project_id"`
			Zone         string `json:"zone"`
			InstanceID   string `json:"instance_id"`
			InstanceName string `json:"instance_name"`
		} `json:"compute_engine"`
	} `json:"google"`
}

// Verify implements agenthub.IdentityVerifier: the token must be signed by
// Google, meant for this server, fresh, from an accepted project, and
// name the host being enrolled by instance ID (or, when projects are
// pinned, by instance name).
func (v *GCPVerifier) Verify(host string, id *agentproto.Identity) (string, error) {
	if id == nil || id.Kind != KindGCP {
		return "", errors.New("identity: not a GCP identity token")
	}
	tok := strings.TrimSpace(id.Document)
	parts := strings.Split(tok, ".")
	if len(tok) > 8<<10 || len(parts) != 3 {
		return "", errors.New("identity: malformed token")
	}
	var hdr struct {
		Alg, Kid, Typ string
	}
	if err := decodeSeg(parts[0], &hdr); err != nil || hdr.Alg != "RS256" || hdr.Kid == "" {
		return "", errors.New("identity: token is not RS256 with a key ID")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("identity: malformed signature")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	keys, err := v.Keys(ctx)
	if err != nil {
		return "", fmt.Errorf("identity: Google's keys: %w", err)
	}
	key, ok := keys[hdr.Kid]
	if !ok {
		return "", errors.New("identity: token signed with a key Google does not list")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return "", errors.New("identity: signature is not Google's")
	}
	var c gcpClaims
	if err := decodeSeg(parts[1], &c); err != nil {
		return "", errors.New("identity: claims are not JSON")
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	ce := c.Google.ComputeEngine
	switch {
	case c.Iss != "https://accounts.google.com" && c.Iss != "accounts.google.com":
		return "", errors.New("identity: issuer is not Google")
	case c.Aud != strings.TrimSuffix(v.Audience, "/"):
		return "", fmt.Errorf("identity: token is for %q, not this server", c.Aud)
	case !now.Before(time.Unix(c.Exp, 0)):
		return "", errors.New("identity: token expired")
	case c.Iat == 0 || now.Sub(time.Unix(c.Iat, 0)) > maxTokenAge || time.Unix(c.Iat, 0).After(now.Add(time.Minute)):
		return "", errors.New("identity: token is not fresh")
	case ce.InstanceID == "" || ce.ProjectID == "":
		return "", errors.New("identity: token has no instance (the agent must ask for format=full)")
	case len(v.Projects) > 0 && !slices.Contains(v.Projects, ce.ProjectID):
		return "", errors.New("identity: instance is in a project that is not accepted")
	case host != ce.InstanceID && (len(v.Projects) == 0 || host != ce.InstanceName):
		return "", fmt.Errorf("identity: token is for instance %s (%s), not %q", ce.InstanceID, ce.InstanceName, host)
	}
	return "gcp:" + ce.ProjectID + "/" + ce.Zone + "/" + ce.InstanceID, nil
}

func decodeSeg(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func parseJWKS(b []byte) (map[string]*rsa.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty, Kid, Alg, N, E string
		} `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(out) == 0 {
		return nil, errors.New("no RSA keys of 2048 bits or more")
	}
	return out, nil
}

// jwksCache fetches a JWKS and keeps it as long as its Cache-Control
// max-age says (5 minutes to a day).
type jwksCache struct {
	url    string
	client *http.Client
	mu     sync.Mutex
	keys   map[string]*rsa.PublicKey
	until  time.Time
}

func (c *jwksCache) get(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys != nil && time.Now().Before(c.until) {
		return c.keys, nil
	}
	cl := c.client
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		if c.keys != nil {
			return c.keys, nil // keep the last good set while Google is unreachable
		}
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		if c.keys != nil {
			return c.keys, nil
		}
		return nil, fmt.Errorf("%s: %s %v", c.url, resp.Status, err)
	}
	keys, err := parseJWKS(b)
	if err != nil {
		return nil, err
	}
	age := 5 * time.Minute
	for _, d := range strings.Split(resp.Header.Get("Cache-Control"), ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(d), "max-age="); ok {
			if n, err := strconv.Atoi(v); err == nil {
				age = min(max(time.Duration(n)*time.Second, 5*time.Minute), 24*time.Hour)
			}
		}
	}
	c.keys, c.until = keys, time.Now().Add(age)
	return keys, nil
}

// FetchGCP reads an identity token for audience (the agent's server URL)
// from the Compute Engine metadata server. It returns nil when there is
// none.
func FetchGCP(ctx context.Context, audience string) *agentproto.Identity {
	return fetchGCP(ctx, "http://169.254.169.254", audience)
}

func fetchGCP(ctx context.Context, base, audience string) *agentproto.Identity {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// The metadata server is link-local: never through a proxy.
	cl := &http.Client{Transport: &http.Transport{Proxy: nil}}
	q := url.Values{"audience": {audience}, "format": {"full"}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/computeMetadata/v1/instance/service-accounts/default/identity?"+q.Encode(), nil)
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := cl.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Metadata-Flavor") != "Google" {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	tok := strings.TrimSpace(string(b))
	if strings.Count(tok, ".") != 2 {
		return nil
	}
	return &agentproto.Identity{Kind: KindGCP, Document: tok}
}

// Verifiers dispatches on the identity's kind.
type Verifiers struct {
	EC2 *EC2Verifier
	GCP *GCPVerifier
}

// Verify implements agenthub.IdentityVerifier.
func (v Verifiers) Verify(host string, id *agentproto.Identity) (string, error) {
	switch {
	case id != nil && id.Kind == KindEC2 && v.EC2 != nil:
		return v.EC2.Verify(host, id)
	case id != nil && id.Kind == KindGCP && v.GCP != nil:
		return v.GCP.Verify(host, id)
	}
	kind := "none"
	if id != nil {
		kind = id.Kind
	}
	return "", fmt.Errorf("identity: this server does not verify %q identities", kind)
}
