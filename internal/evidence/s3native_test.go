package evidence

import (
	"context"
	"net/url"
	"testing"
	"time"
)

// Test vectors from the Amazon S3 SigV4 documentation ("Examples:
// Signature Calculations"), with its published example credentials.
var docCreds = Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
var docTime = time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

func TestSigV4HeaderVector(t *testing.T) {
	h := map[string]string{
		"host": "examplebucket.s3.amazonaws.com", "range": "bytes=0-9",
		"x-amz-content-sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"x-amz-date":           "20130524T000000Z",
	}
	sig, signed := signature(docCreds, "us-east-1", "GET", "/test.txt", url.Values{}, h, h["x-amz-content-sha256"], docTime)
	if sig != "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41" || signed != "host;range;x-amz-content-sha256;x-amz-date" {
		t.Fatalf("got %s (%s)", sig, signed)
	}
}

func TestSigV4PresignVector(t *testing.T) {
	q := url.Values{
		"X-Amz-Algorithm": {"AWS4-HMAC-SHA256"}, "X-Amz-Credential": {"AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request"},
		"X-Amz-Date": {"20130524T000000Z"}, "X-Amz-Expires": {"86400"}, "X-Amz-SignedHeaders": {"host"},
	}
	sig, _ := signature(docCreds, "us-east-1", "GET", "/test.txt", q, map[string]string{"host": "examplebucket.s3.amazonaws.com"}, unsignedPayload, docTime)
	if sig != "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404" {
		t.Fatalf("got %s", sig)
	}
}

func TestPresignPartIsScoped(t *testing.T) {
	c := &S3Client{Bucket: "ir-evidence", Region: "us-east-1", Creds: func(_ context.Context) (Credentials, error) { return docCreds, nil }, Now: func() time.Time { return docTime }}
	u, h, err := c.PresignPart(context.Background(), "ssh-mcp/web-1/x.tar.gz", "UPLOAD1", 3, "abc=", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := url.Parse(u)
	q := p.Query()
	if p.Host != "ir-evidence.s3.us-east-1.amazonaws.com" || p.EscapedPath() != "/ssh-mcp/web-1/x.tar.gz" ||
		q.Get("partNumber") != "3" || q.Get("uploadId") != "UPLOAD1" || q.Get("X-Amz-Expires") != "900" ||
		q.Get("X-Amz-SignedHeaders") != "host;x-amz-checksum-sha256" || h["x-amz-checksum-sha256"] != "abc=" || q.Get("X-Amz-Signature") == "" {
		t.Fatalf("%s %v", u, h)
	}
	// A different part, key or checksum gets a different signature.
	u2, _, _ := c.PresignPart(context.Background(), "ssh-mcp/web-1/x.tar.gz", "UPLOAD1", 3, "abd=", 15*time.Minute)
	u3, _, _ := c.PresignPart(context.Background(), "ssh-mcp/web-1/y.tar.gz", "UPLOAD1", 3, "abc=", 15*time.Minute)
	sig := func(s string) string { p, _ := url.Parse(s); return p.Query().Get("X-Amz-Signature") }
	if sig(u) == sig(u2) || sig(u) == sig(u3) {
		t.Fatal("signature not bound to checksum and key")
	}
}

func TestEscapePath(t *testing.T) {
	if got := escapePath("a b/c+d/é"); got != "a%20b/c%2Bd/%C3%A9" {
		t.Fatal(got)
	}
}
