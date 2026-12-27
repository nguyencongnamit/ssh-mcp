// Package cloudid binds a check-in agent's enrolment to the cloud's own
// statement of which instance it runs on (the EC2 instance identity
// document), so a join token cannot enrol a machine that claims to be
// another instance.
package cloudid

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
)

// KindEC2 is the EC2 instance identity document, RSA-SHA256 signed.
const KindEC2 = "ec2"

// EC2Doc is the part of the identity document that is checked.
type EC2Doc struct {
	InstanceID  string `json:"instanceId"`
	AccountID   string `json:"accountId"`
	Region      string `json:"region"`
	PendingTime string `json:"pendingTime"`
}

// EC2Verifier checks EC2 instance identity documents.
type EC2Verifier struct {
	// Certs are AWS's public certificates for the RSA-SHA256 signature of
	// the regions in use (from the EC2 user guide, "Verify the instance
	// identity document"), configured by the operator.
	Certs []*x509.Certificate
	// Accounts, when set, are the only AWS accounts accepted.
	Accounts []string
}

// LoadEC2Verifier reads the certificates (PEM file) and the account list.
func LoadEC2Verifier(certFile string, accounts []string) (*EC2Verifier, error) {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	v := &EC2Verifier{Accounts: accounts}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", certFile, err)
		}
		if _, ok := c.PublicKey.(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("%s: certificate is not RSA", certFile)
		}
		v.Certs = append(v.Certs, c)
	}
	if len(v.Certs) == 0 {
		return nil, fmt.Errorf("%s: no certificates", certFile)
	}
	return v, nil
}

// Verify implements agenthub.IdentityVerifier: the document must be
// signed by AWS, name the host being enrolled, and belong to an accepted
// account.
func (v *EC2Verifier) Verify(host string, id *agentproto.Identity) (string, error) {
	if id == nil || id.Kind != KindEC2 {
		return "", errors.New("identity: not an EC2 identity document")
	}
	doc := []byte(id.Document)
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(id.Signature))
	if err != nil || len(doc) == 0 || len(doc) > 8<<10 {
		return "", errors.New("identity: malformed document or signature")
	}
	sum := sha256.Sum256(doc)
	ok := false
	for _, c := range v.Certs {
		if rsa.VerifyPKCS1v15(c.PublicKey.(*rsa.PublicKey), crypto.SHA256, sum[:], sig) == nil {
			ok = true
			break
		}
	}
	if !ok {
		return "", errors.New("identity: signature is not AWS's")
	}
	var d EC2Doc
	if err := json.Unmarshal(doc, &d); err != nil {
		return "", errors.New("identity: document is not JSON")
	}
	switch {
	case d.InstanceID == "" || d.InstanceID != host:
		return "", fmt.Errorf("identity: document is for instance %q, not %q", d.InstanceID, host)
	case len(v.Accounts) > 0 && !slices.Contains(v.Accounts, d.AccountID):
		return "", errors.New("identity: instance is in an account that is not accepted")
	}
	return "ec2:" + d.InstanceID, nil
}

// FetchEC2 reads the identity document from IMDSv2 (the agent side). It
// returns nil when there is no metadata service.
func FetchEC2(ctx context.Context) *agentproto.Identity {
	return fetchEC2(ctx, "http://169.254.169.254")
}

func fetchEC2(ctx context.Context, base string) *agentproto.Identity {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// IMDS is link-local: never through a proxy.
	cl := &http.Client{Transport: &http.Transport{Proxy: nil}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, base+"/latest/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	resp, err := cl.Do(req)
	if err != nil {
		return nil
	}
	tok, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	get := func(p string) []byte {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+p, nil)
		req.Header.Set("X-aws-ec2-metadata-token", string(bytes.TrimSpace(tok)))
		resp, err := cl.Do(req)
		if err != nil {
			return nil
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		return b
	}
	doc := get("/latest/dynamic/instance-identity/document")
	sig := get("/latest/dynamic/instance-identity/signature")
	if doc == nil || sig == nil {
		return nil
	}
	return &agentproto.Identity{Kind: KindEC2, Document: string(doc), Signature: string(sig)}
}
