package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentca"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
)

// Client talks to the server's agent listener. It only ever dials out.
type Client struct {
	Cfg *Config

	mu     sync.Mutex
	cert   *tls.Certificate
	leaf   *x509.Certificate
	key    []byte
	roots  *x509.CertPool
	http   *http.Client
	upload *http.Client
}

// ErrRevoked means the server refused the agent's certificate.
var ErrRevoked = errors.New("server refused this agent (revoked, replaced or not enrolled)")

func (c *Client) init() error {
	if c.roots != nil {
		return nil
	}
	b, err := os.ReadFile(c.Cfg.ServerCA)
	if err != nil {
		return fmt.Errorf("server CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return errors.New("server CA: no certificate")
	}
	c.roots = pool
	proxy := http.ProxyFromEnvironment
	if c.Cfg.Proxy != "" {
		u, _ := url.Parse(c.Cfg.Proxy)
		proxy = http.ProxyURL(u)
	}
	tr := &http.Transport{
		Proxy:               proxy,
		DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.cert == nil {
					return &tls.Certificate{}, nil // enrolment: no certificate yet
				}
				return c.cert, nil
			},
		},
		MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second, ForceAttemptHTTP2: true,
	}
	c.http = &http.Client{Transport: tr, Timeout: 60 * time.Second}
	// Evidence uploads go to the sink (S3), not the server: the system
	// roots, the same proxy, no client certificate.
	upTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.Cfg.UploadCA != "" {
		sys, err := x509.SystemCertPool()
		if err != nil || sys == nil {
			sys = x509.NewCertPool()
		}
		b, err := os.ReadFile(c.Cfg.UploadCA)
		if err != nil || !sys.AppendCertsFromPEM(b) {
			return fmt.Errorf("upload_ca: no certificate in %s", c.Cfg.UploadCA)
		}
		upTLS.RootCAs = sys
	}
	c.upload = &http.Client{Transport: &http.Transport{Proxy: proxy, TLSClientConfig: upTLS, TLSHandshakeTimeout: 15 * time.Second, ForceAttemptHTTP2: true}, Timeout: 15 * time.Minute}
	return nil
}

// SetIdentity installs the client certificate.
func (c *Client) SetIdentity(certPEM, keyPEM []byte) error {
	tc, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(tc.Certificate[0])
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.cert, c.leaf, c.key = &tc, leaf, keyPEM
	c.mu.Unlock()
	// The client certificate is sent once per TLS connection: a connection
	// opened before (enrolment, or the old certificate) must not be reused.
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	return nil
}

// Leaf returns the current client certificate.
func (c *Client) Leaf() *x509.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leaf
}

func (c *Client) url(path string) string { return strings.TrimSuffix(c.Cfg.Server, "/") + path }

func (c *Client) call(ctx context.Context, method, path string, in, out any, timeout time.Duration) error {
	if err := c.init(); err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "ssh-mcp-agent/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%w: %s", ErrRevoked, strings.TrimSpace(string(msg)))
	case resp.StatusCode/100 != 2:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, agentproto.MaxResultText+(1<<20))).Decode(out)
}

// Enroll exchanges a join token for a client certificate and saves the
// state. The private key is made here and never leaves the host.
func (c *Client) Enroll(ctx context.Context, token string, id *agentproto.Identity) (*State, error) {
	keyPEM, csr, err := agentca.NewCSR()
	if err != nil {
		return nil, err
	}
	var out agentproto.Enrolled
	if err := c.call(ctx, http.MethodPost, "/v1/enroll", agentproto.Enroll{Token: token, Host: c.Cfg.Host, CSR: string(csr), Version: Version, Identity: id}, &out, 60*time.Second); err != nil {
		return nil, err
	}
	if _, err := agentproto.ParsePublicKey([]byte(out.TaskKey)); err != nil {
		return nil, err
	}
	if err := c.checkIssued([]byte(out.Cert)); err != nil {
		return nil, err
	}
	if err := writeAtomic(c.Cfg.statePath("key.pem"), keyPEM); err != nil {
		return nil, err
	}
	st := &State{AgentID: out.AgentID, Cert: out.Cert, CA: out.CA, TaskKey: out.TaskKey}
	if err := c.Cfg.SaveState(st); err != nil {
		return nil, err
	}
	return st, c.SetIdentity([]byte(out.Cert), keyPEM)
}

// checkIssued verifies a client certificate against the pinned CA and that
// it names this host.
func (c *Client) checkIssued(certPEM []byte) error {
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return errors.New("server sent no certificate")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: c.roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("issued certificate: %w", err)
	}
	if _, host, err := agentca.Identify(cert); err != nil || host != c.Cfg.Host {
		return errors.New("issued certificate is for another host")
	}
	return nil
}

// Renew gets a new certificate, for a new key pair.
func (c *Client) Renew(ctx context.Context, st *State) error {
	keyPEM, csr, err := agentca.NewCSR()
	if err != nil {
		return err
	}
	var out agentproto.Enrolled
	if err := c.call(ctx, http.MethodPost, "/v1/renew", agentproto.Renew{CSR: string(csr)}, &out, 60*time.Second); err != nil {
		return err
	}
	if err := c.checkIssued([]byte(out.Cert)); err != nil {
		return err
	}
	if err := writeAtomic(c.Cfg.statePath("key.pem.new"), keyPEM); err != nil {
		return err
	}
	st.Cert = out.Cert
	if err := c.Cfg.SaveState(st); err != nil {
		return err
	}
	if err := os.Rename(c.Cfg.statePath("key.pem.new"), c.Cfg.statePath("key.pem")); err != nil {
		return err
	}
	return c.SetIdentity([]byte(out.Cert), keyPEM)
}

// Poll long-polls for tasks.
func (c *Client) Poll(ctx context.Context) (*agentproto.Poll, error) {
	var p agentproto.Poll
	err := c.call(ctx, http.MethodGet, "/v1/tasks?wait=25", nil, &p, 45*time.Second)
	return &p, err
}

// Heartbeat reports the inventory.
func (c *Client) Heartbeat(ctx context.Context, hb agentproto.Heartbeat) (*agentproto.HeartbeatReply, error) {
	var r agentproto.HeartbeatReply
	err := c.call(ctx, http.MethodPost, "/v1/heartbeat", hb, &r, 30*time.Second)
	return &r, err
}

// Report sends a task's result.
func (c *Client) Report(ctx context.Context, r agentproto.Result) error {
	return c.call(ctx, http.MethodPost, "/v1/results/"+url.PathEscape(r.TaskID), r, nil, 60*time.Second)
}

// PartURL asks for a presigned URL for one evidence part.
func (c *Client) PartURL(ctx context.Context, task string, pr agentproto.PartRequest) (*agentproto.PartURL, error) {
	var u agentproto.PartURL
	err := c.call(ctx, http.MethodPost, "/v1/uploads/"+url.PathEscape(task)+"/parts", pr, &u, 30*time.Second)
	return &u, err
}

// PutPart uploads one part to a presigned URL and returns its ETag.
func (c *Client) PutPart(ctx context.Context, u *agentproto.PartURL, body []byte) (string, error) {
	if err := c.init(); err != nil {
		return "", err
	}
	pu, err := url.Parse(u.URL)
	if err != nil || pu.Scheme != "https" {
		return "", errors.New("presigned URL must be https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.URL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	for k, v := range u.Headers {
		if strings.EqualFold(k, "x-amz-checksum-sha256") {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.upload.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("upload part: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	et := resp.Header.Get("ETag")
	if et == "" {
		return "", errors.New("upload part: no ETag")
	}
	return et, nil
}
