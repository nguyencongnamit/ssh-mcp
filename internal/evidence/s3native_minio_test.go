//go:build s3it

package evidence

// Integration test against an S3-compatible store (the test bed runs MinIO):
//
//	S3IT_ENDPOINT=http://127.0.0.1:19000 S3IT_BUCKET=evidence AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... \
//	  go test -tags s3it ./internal/evidence -run S3IT

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestS3ITMultipartPresigned(t *testing.T) {
	c := &S3Client{Bucket: os.Getenv("S3IT_BUCKET"), Region: "us-east-1", Endpoint: os.Getenv("S3IT_ENDPOINT"), Creds: DefaultCredentials("")}
	ctx := context.Background()
	key := fmt.Sprintf("it/%d/x.bin", time.Now().UnixNano())
	id, err := c.CreateMultipart(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	parts := [][]byte{bytes.Repeat([]byte("a"), 5<<20), []byte("tail")}
	var done []CompletedPart
	put := func(url string, h map[string]string, body []byte) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
		for k, v := range h {
			req.Header.Set(k, v)
		}
		return http.DefaultClient.Do(req)
	}
	for i, p := range parts {
		sum := sha256.Sum256(p)
		b := base64.StdEncoding.EncodeToString(sum[:])
		u, h, err := c.PresignPart(ctx, key, id, i+1, b, 5*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		// Other bytes with the same URL are refused.
		if resp, err := put(u, h, append([]byte("x"), p...)); err == nil && resp.StatusCode/100 == 2 {
			t.Fatalf("part %d: different content accepted", i+1)
		}
		// The URL cannot write another key.
		other := strings.Replace(u, "/x.bin?", "/y.bin?", 1)
		if resp, err := put(other, h, p); err == nil && resp.StatusCode/100 == 2 {
			t.Fatalf("part %d: URL reused for another key", i+1)
		}
		resp, err := put(u, h, p)
		if err != nil || resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("part %d: %v %s", i+1, err, b)
		}
		done = append(done, CompletedPart{N: i + 1, ETag: resp.Header.Get("ETag"), SHA256: b})
	}
	if err := c.CompleteMultipart(ctx, key, id, done); err != nil {
		t.Fatal(err)
	}
	if err := c.PutSmall(ctx, key+".sha256", []byte("x\n")); err != nil {
		t.Fatal(err)
	}
	if err := c.PutSmall(ctx, key+".sha256", []byte("y\n")); err == nil {
		t.Fatal("sidecar overwritten")
	}
}
