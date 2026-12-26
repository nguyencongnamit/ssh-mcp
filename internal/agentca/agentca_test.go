package agentca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func newCA(t *testing.T) *CA {
	d := t.TempDir()
	c, err := Generate(filepath.Join(d, "k"), filepath.Join(d, "c"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignClientSetsIdentity(t *testing.T) {
	c := newCA(t)
	_, csr, _ := NewCSR()
	cert, _, err := c.SignClient(csr, "agt_aaaaaaaa", "web-1")
	if err != nil {
		t.Fatal(err)
	}
	id, host, err := Identify(cert)
	if err != nil || id != "agt_aaaaaaaa" || host != "web-1" {
		t.Fatal(id, host, err)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || cert.IsCA {
		t.Fatal("client cert usages")
	}
	pool := x509.NewCertPool()
	pool.AddCert(c.Cert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
}

func TestSignClientRefuses(t *testing.T) {
	c := newCA(t)
	_, csr, _ := NewCSR()
	if _, _, err := c.SignClient(csr, "../x", "web-1"); err == nil {
		t.Error("bad agent id")
	}
	if _, _, err := c.SignClient(csr, "agt_aaaaaaaa", "web/1"); err == nil {
		t.Error("bad host")
	}
	if _, _, err := c.SignClient([]byte("garbage"), "agt_aaaaaaaa", "web-1"); err == nil {
		t.Error("garbage CSR")
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, rk)
	if _, _, err := c.SignClient(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), "agt_aaaaaaaa", "web-1"); err == nil {
		t.Error("RSA CSR accepted")
	}
	// A CSR with a tampered signature.
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, ek)
	der[len(der)-3] ^= 0xff
	if _, _, err := c.SignClient(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), "agt_aaaaaaaa", "web-1"); err == nil {
		t.Error("tampered CSR accepted")
	}
}

func TestLoadRefusesReadableKey(t *testing.T) {
	d := t.TempDir()
	if _, err := Generate(filepath.Join(d, "k"), filepath.Join(d, "c")); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(d, "k"), 0o640)
	if _, err := Load(filepath.Join(d, "k"), filepath.Join(d, "c")); err == nil {
		t.Fatal("group-readable key accepted")
	}
}
