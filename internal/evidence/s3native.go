package evidence

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This file is a minimal S3 client: SigV4 signing, multipart upload with
// per-part SHA-256 checksums, and presigned UploadPart URLs. It needs no
// SDK; credentials come from the environment or the AWS CLI's
// "configure export-credentials" (instance role, SSO, profiles).

// Credentials are AWS access keys.
type Credentials struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
}

// CredentialSource returns current credentials.
type CredentialSource func(ctx context.Context) (Credentials, error)

// DefaultCredentials uses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY /
// AWS_SESSION_TOKEN when set, otherwise the AWS CLI, cached until five
// minutes before expiry.
func DefaultCredentials(profile string) CredentialSource {
	var mu sync.Mutex
	var cached Credentials
	var until time.Time
	return func(ctx context.Context) (Credentials, error) {
		if id, sec := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"); id != "" && sec != "" {
			return Credentials{AccessKeyID: id, SecretAccessKey: sec, SessionToken: os.Getenv("AWS_SESSION_TOKEN")}, nil
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Now().Before(until) {
			return cached, nil
		}
		args := []string{"configure", "export-credentials", "--format", "process"}
		if profile != "" {
			args = append(args, "--profile", profile)
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(cctx, "aws", args...).Output()
		if err != nil {
			return Credentials{}, fmt.Errorf("aws configure export-credentials: %w", err)
		}
		var c Credentials
		if err := json.Unmarshal(out, &c); err != nil || c.AccessKeyID == "" {
			return Credentials{}, errors.New("aws configure export-credentials: no credentials")
		}
		cached, until = c, time.Now().Add(10*time.Minute)
		if exp, err := time.Parse(time.RFC3339, c.Expiration); err == nil && exp.Add(-5*time.Minute).Before(until) {
			until = exp.Add(-5 * time.Minute)
		}
		return c, nil
	}
}

// S3Client talks to one bucket.
type S3Client struct {
	Bucket string
	Region string
	// Endpoint overrides https://<bucket>.s3.<region>.amazonaws.com, for
	// S3-compatible stores (path-style: Endpoint/Bucket/key).
	Endpoint string
	KMSKeyID string
	Creds    CredentialSource
	HTTP     *http.Client
	Now      func() time.Time
}

func (c *S3Client) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *S3Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

// target returns the scheme+host and the escaped path of key.
func (c *S3Client) target(key string) (base, host, rawPath string, err error) {
	if c.Endpoint != "" {
		u, err := url.Parse(strings.TrimSuffix(c.Endpoint, "/"))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" {
			return "", "", "", fmt.Errorf("invalid s3 endpoint %q", c.Endpoint)
		}
		return u.Scheme + "://" + u.Host, u.Host, "/" + uriEncode(c.Bucket, true) + "/" + escapePath(key), nil
	}
	host = c.Bucket + ".s3." + c.Region + ".amazonaws.com"
	return "https://" + host, host, "/" + escapePath(key), nil
}

// escapePath percent-encodes each path segment as SigV4 requires.
func escapePath(key string) string {
	segs := strings.Split(key, "/")
	for i, s := range segs {
		segs[i] = uriEncode(s, false)
	}
	return strings.Join(segs, "/")
}

func uriEncode(s string, slash bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !slash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func hmacSHA(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

func hexSHA(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

const unsignedPayload = "UNSIGNED-PAYLOAD"

// signature computes a SigV4 signature. query is the full query (without
// the signature itself); headers are lower-cased names to values, all of
// them signed.
func signature(cr Credentials, region, method, rawPath string, query url.Values, headers map[string]string, payloadHash string, t time.Time) (sig, signedHeaders string) {
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, k := range names {
		ch.WriteString(k + ":" + strings.TrimSpace(headers[k]) + "\n")
	}
	signedHeaders = strings.Join(names, ";")
	canonical := strings.Join([]string{method, rawPath, canonicalQuery(query), ch.String(), signedHeaders, payloadHash}, "\n")
	date := t.Format("20060102")
	scope := date + "/" + region + "/s3/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + t.Format("20060102T150405Z") + "\n" + scope + "\n" + hexSHA([]byte(canonical))
	k := hmacSHA([]byte("AWS4"+cr.SecretAccessKey), date)
	k = hmacSHA(k, region)
	k = hmacSHA(k, "s3")
	k = hmacSHA(k, "aws4_request")
	return hex.EncodeToString(hmacSHA(k, sts)), signedHeaders
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, uriEncode(k, true)+"="+uriEncode(v, true))
		}
	}
	return strings.Join(parts, "&")
}

// do sends a signed request with a body held in memory.
func (c *S3Client) do(ctx context.Context, method, key string, query url.Values, extra map[string]string, body []byte) (*http.Response, error) {
	cr, err := c.Creds(ctx)
	if err != nil {
		return nil, err
	}
	base, host, rawPath, err := c.target(key)
	if err != nil {
		return nil, err
	}
	t := c.now()
	ph := hexSHA(body)
	h := map[string]string{"host": host, "x-amz-date": t.Format("20060102T150405Z"), "x-amz-content-sha256": ph}
	if cr.SessionToken != "" {
		h["x-amz-security-token"] = cr.SessionToken
	}
	for k, v := range extra {
		h[strings.ToLower(k)] = v
	}
	sig, signed := signature(cr, c.Region, method, rawPath, query, h, ph, t)
	full := base + rawPath
	if q := canonicalQuery(query); q != "" {
		full += "?" + q
	}
	req, err := http.NewRequestWithContext(ctx, method, full, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range h {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s/%s/s3/aws4_request, SignedHeaders=%s, Signature=%s",
		cr.AccessKeyID, t.Format("20060102"), c.Region, signed, sig))
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("s3 %s: %s: %s", method, resp.Status, s3Error(b))
	}
	return resp, nil
}

func s3Error(b []byte) string {
	var e struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	if xml.Unmarshal(b, &e) == nil && e.Code != "" {
		return e.Code + ": " + e.Message
	}
	return strings.TrimSpace(string(b))
}

func (c *S3Client) sse() map[string]string {
	if c.KMSKeyID == "" {
		return nil
	}
	return map[string]string{"x-amz-server-side-encryption": "aws:kms", "x-amz-server-side-encryption-aws-kms-key-id": c.KMSKeyID}
}

// PutSmall writes a small object in one request, create-only.
func (c *S3Client) PutSmall(ctx context.Context, key string, body []byte) error {
	sum := sha256.Sum256(body)
	h := map[string]string{"if-none-match": "*", "x-amz-checksum-sha256": b64(sum[:])}
	for k, v := range c.sse() {
		h[k] = v
	}
	resp, err := c.do(ctx, http.MethodPut, key, url.Values{}, h, body)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// CreateMultipart starts a multipart upload with SHA-256 part checksums.
func (c *S3Client) CreateMultipart(ctx context.Context, key string) (string, error) {
	h := map[string]string{"x-amz-checksum-algorithm": "SHA256"}
	for k, v := range c.sse() {
		h[k] = v
	}
	resp, err := c.do(ctx, http.MethodPost, key, url.Values{"uploads": {""}}, h, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var r struct {
		UploadID string `xml:"UploadId"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil || r.UploadID == "" {
		return "", fmt.Errorf("create multipart upload: no upload id")
	}
	return r.UploadID, nil
}

// PresignPart returns a URL valid for ttl that uploads exactly part n of
// uploadID to key, with exactly the given SHA-256 (base64): S3 rejects any
// other key, part, upload or content.
func (c *S3Client) PresignPart(ctx context.Context, key, uploadID string, n int, sha256b64 string, ttl time.Duration) (string, map[string]string, error) {
	cr, err := c.Creds(ctx)
	if err != nil {
		return "", nil, err
	}
	base, host, rawPath, err := c.target(key)
	if err != nil {
		return "", nil, err
	}
	t := c.now()
	q := url.Values{
		"partNumber":          {strconv.Itoa(n)},
		"uploadId":            {uploadID},
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {cr.AccessKeyID + "/" + t.Format("20060102") + "/" + c.Region + "/s3/aws4_request"},
		"X-Amz-Date":          {t.Format("20060102T150405Z")},
		"X-Amz-Expires":       {strconv.Itoa(int(ttl.Seconds()))},
		"X-Amz-SignedHeaders": {"host;x-amz-checksum-sha256"},
	}
	if cr.SessionToken != "" {
		q.Set("X-Amz-Security-Token", cr.SessionToken)
	}
	h := map[string]string{"host": host, "x-amz-checksum-sha256": sha256b64}
	sig, _ := signature(cr, c.Region, http.MethodPut, rawPath, q, h, unsignedPayload, t)
	q.Set("X-Amz-Signature", sig)
	return base + rawPath + "?" + canonicalQuery(q), map[string]string{"x-amz-checksum-sha256": sha256b64}, nil
}

// CompletedPart is one uploaded part.
type CompletedPart struct {
	N      int
	ETag   string
	SHA256 string // base64
}

// CompleteMultipart finishes the upload. S3 checks every part's checksum.
func (c *S3Client) CompleteMultipart(ctx context.Context, key, uploadID string, parts []CompletedPart) error {
	var b bytes.Buffer
	b.WriteString("<CompleteMultipartUpload>")
	for _, p := range parts {
		fmt.Fprintf(&b, "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag><ChecksumSHA256>%s</ChecksumSHA256></Part>",
			p.N, xmlEscape(p.ETag), xmlEscape(p.SHA256))
	}
	b.WriteString("</CompleteMultipartUpload>")
	resp, err := c.do(ctx, http.MethodPost, key, url.Values{"uploadId": {uploadID}}, map[string]string{"if-none-match": "*"}, b.Bytes())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// S3 can answer 200 with an error document.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if bytes.Contains(body, []byte("<Error>")) {
		return fmt.Errorf("complete multipart upload: %s", s3Error(body))
	}
	return nil
}

// AbortMultipart drops an unfinished upload.
func (c *S3Client) AbortMultipart(ctx context.Context, key, uploadID string) error {
	resp, err := c.do(ctx, http.MethodDelete, key, url.Values{"uploadId": {uploadID}}, nil, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
