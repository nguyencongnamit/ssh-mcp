package cloudid

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
)

func signer(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test metadata signer"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	return k, c
}

func sign(k *rsa.PrivateKey, doc string) string {
	sum := sha256.Sum256([]byte(doc))
	s, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	return base64.StdEncoding.EncodeToString(s)
}

func TestEC2Verify(t *testing.T) {
	k, c := signer(t)
	other, _ := signer(t)
	v := &EC2Verifier{Certs: []*x509.Certificate{c}, Accounts: []string{"000000000001"}}
	doc := `{"instanceId":"i-0aaaaaaaaaaaaaaa1","accountId":"000000000001","region":"us-east-1"}`
	id := &agentproto.Identity{Kind: KindEC2, Document: doc, Signature: sign(k, doc)}
	if label, err := v.Verify("i-0aaaaaaaaaaaaaaa1", id); err != nil || label != "ec2:i-0aaaaaaaaaaaaaaa1" {
		t.Fatalf("%q %v", label, err)
	}
	if _, err := v.Verify("i-0bbbbbbbbbbbbbbb2", id); err == nil {
		t.Error("document for another instance accepted")
	}
	if _, err := v.Verify("i-0aaaaaaaaaaaaaaa1", &agentproto.Identity{Kind: KindEC2, Document: doc, Signature: sign(other, doc)}); err == nil {
		t.Error("signature by another key accepted")
	}
	forged := strings.Replace(doc, "000000000001", "000000000009", 1)
	if _, err := v.Verify("i-0aaaaaaaaaaaaaaa1", &agentproto.Identity{Kind: KindEC2, Document: forged, Signature: sign(k, doc)}); err == nil {
		t.Error("edited document accepted")
	}
	wrongAcct := strings.Replace(doc, "000000000001", "000000000009", 1)
	if _, err := v.Verify("i-0aaaaaaaaaaaaaaa1", &agentproto.Identity{Kind: KindEC2, Document: wrongAcct, Signature: sign(k, wrongAcct)}); err == nil {
		t.Error("account not accepted, yet accepted")
	}
}

func TestFetchEC2IMDSv2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			w.Write([]byte("tok"))
		case r.Header.Get("X-aws-ec2-metadata-token") != "tok":
			http.Error(w, "no token", http.StatusUnauthorized)
		case r.URL.Path == "/latest/dynamic/instance-identity/document":
			w.Write([]byte(`{"instanceId":"i-1"}`))
		case r.URL.Path == "/latest/dynamic/instance-identity/signature":
			w.Write([]byte("c2ln"))
		}
	}))
	defer srv.Close()
	id := fetchEC2(context.Background(), srv.URL)
	if id == nil || id.Document != `{"instanceId":"i-1"}` || id.Signature != "c2ln" {
		t.Fatalf("%+v", id)
	}
	if fetchEC2(context.Background(), "http://127.0.0.1:1") != nil {
		t.Fatal("no metadata service should give nil")
	}
}
