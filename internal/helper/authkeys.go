package helper

// authorized_keys: for every local account, the type, SHA256 fingerprint,
// comment and options of each authorized key. Key material never leaves
// this file: each line is parsed and only derived fields are printed.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/dsa" //nolint:staticcheck // only to report the size of legacy DSA keys
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

const (
	maxAccounts      = 5000
	maxAuthKeysBytes = 1 << 20
	maxCommentBytes  = 256
	maxOptionBytes   = 512
	maxInvalidLines  = 20 // per file
)

// defaultAuthorizedKeysFile is OpenSSH's compiled-in default.
var defaultAuthorizedKeysFile = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

type account struct {
	name string
	uid  int
	home string
}

// localAccounts parses /etc/passwd. Accounts from NSS sources such as LDAP
// or SSSD are not listed; the tool says so in its summary.
func (h *Helper) localAccounts() ([]account, error) {
	b, err := readCapped(h.sysPath("/etc/passwd"), 8<<20)
	if err != nil {
		return nil, err
	}
	var out []account
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || f[0] == "" || strings.HasPrefix(f[0], "+") || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || !strings.HasPrefix(f[5], "/") {
			continue
		}
		out = append(out, account{name: f[0], uid: uid, home: filepath.Clean(f[5])})
		if len(out) >= maxAccounts {
			break
		}
	}
	return out, nil
}

// expandAuthorizedKeysFile applies sshd's %% %h %u %U tokens; relative
// results are relative to the home directory, as in sshd.
func expandAuthorizedKeysFile(pattern string, a account) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(pattern) {
			return "", false
		}
		i++
		switch pattern[i] {
		case '%':
			b.WriteByte('%')
		case 'h':
			b.WriteString(a.home)
		case 'u':
			b.WriteString(a.name)
		case 'U':
			b.WriteString(strconv.Itoa(a.uid))
		default:
			return "", false // unknown token: skip rather than guess
		}
	}
	p := b.String()
	if !strings.HasPrefix(p, "/") {
		p = filepath.Join(a.home, p)
	}
	return filepath.Clean(p), true
}

type akRecord struct {
	Kind        string   `json:"kind"`
	Source      string   `json:"source,omitempty"`
	Patterns    []string `json:"authorized_keys_file,omitempty"`
	KeysCommand string   `json:"authorized_keys_command,omitempty"`
	User        string   `json:"user,omitempty"`
	UID         *int     `json:"uid,omitempty"`
	File        string   `json:"file,omitempty"`
	Line        int      `json:"line,omitempty"`
	Type        string   `json:"type,omitempty"`
	Bits        int      `json:"bits,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Comment     *string  `json:"comment,omitempty"`
	Options     []string `json:"options,omitempty"`
	Error       string   `json:"error,omitempty"`
	Accounts    *int     `json:"accounts,omitempty"`
	Files       *int     `json:"files,omitempty"`
	Keys        *int     `json:"keys,omitempty"`
	Unreadable  *int     `json:"unreadable,omitempty"`
	Note        string   `json:"note,omitempty"`
}

func intp(n int) *int { return &n }

// writeAuthorizedKeys scans every account's authorized_keys files and writes
// JSON lines. cfg is `sshd -T` output when available (for AuthorizedKeysFile
// and AuthorizedKeysCommand), else nil and OpenSSH's defaults apply.
func (h *Helper) writeAuthorizedKeys(ctx context.Context, w io.Writer, source string, cfg []byte) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	patterns := authorizedKeysFiles(cfg)
	meta := akRecord{Kind: "meta", Source: source}
	if len(patterns) == 0 {
		patterns = defaultAuthorizedKeysFile
		meta.Note = "AuthorizedKeysFile not readable from sshd -T; using the OpenSSH default"
	}
	meta.Patterns = patterns
	if cmd := sshdKeyword(cfg, "authorizedkeyscommand"); cmd != "" && cmd != "none" {
		meta.KeysCommand = cmd
		meta.Note = strings.TrimSpace(meta.Note + "; keys served by AuthorizedKeysCommand are not listed")
		meta.Note = strings.TrimPrefix(meta.Note, "; ")
	}
	if err := enc.Encode(meta); err != nil {
		return err
	}
	accts, err := h.localAccounts()
	if err != nil {
		return enc.Encode(akRecord{Kind: "error", File: "/etc/passwd", Error: errText(err)})
	}
	seen := map[string]bool{}
	files, keys, unreadable := 0, 0, 0
	for _, a := range accts {
		if ctx.Err() != nil {
			_ = enc.Encode(akRecord{Kind: "error", Error: "timed out; list is incomplete"})
			break
		}
		for _, pat := range patterns {
			if pat == "none" {
				continue
			}
			p, ok := expandAuthorizedKeysFile(pat, a)
			if !ok || seen[p] {
				continue
			}
			seen[p] = true
			recs, err := h.scanAuthorizedKeys(p, a)
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				continue
			}
			files++
			if err != nil {
				unreadable++
				if err := enc.Encode(akRecord{Kind: "error", User: a.name, UID: intp(a.uid), File: p, Error: errText(err)}); err != nil {
					return err
				}
				continue
			}
			for _, r := range recs {
				if r.Kind == "key" {
					keys++
				}
				if err := enc.Encode(r); err != nil {
					return err
				}
			}
		}
	}
	sum := akRecord{Kind: "summary", Accounts: intp(len(accts)), Files: intp(files), Keys: intp(keys), Unreadable: intp(unreadable),
		Note: "accounts from /etc/passwd only (not LDAP/SSSD)"}
	if unreadable > 0 && source == "agent-ro" {
		sum.Note += "; some files are unreadable as agent-ro, enable the root report service for a complete view (docs/tools.md#root-reports)"
	}
	return enc.Encode(sum)
}

func errText(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, syscall.ELOOP):
		return "is a symlink; not followed"
	}
	return oneLine(err.Error())
}

// scanAuthorizedKeys opens p without following a final symlink, refuses
// anything but a regular file owned by the account or root (what sshd's
// StrictModes accepts), and parses it line by line.
func (h *Helper) scanAuthorizedKeys(p string, a account) ([]akRecord, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != a.uid && st.Uid != 0 {
		return nil, errors.New("not owned by the account or root; sshd ignores it")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAuthKeysBytes))
	if err != nil {
		return nil, err
	}
	var recs []akRecord
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxAuthKeysBytes)
	n, invalid := 0, 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		pub, comment, opts, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			// Never echo the line: it may be a private key pasted by mistake.
			if invalid++; invalid > maxInvalidLines {
				continue
			}
			recs = append(recs, akRecord{Kind: "invalid", User: a.name, UID: intp(a.uid), File: p, Line: n, Error: "not a public key line"})
			continue
		}
		c := truncate(comment, maxCommentBytes)
		for i := range opts {
			opts[i] = truncate(opts[i], maxOptionBytes)
		}
		recs = append(recs, akRecord{Kind: "key", User: a.name, UID: intp(a.uid), File: p, Line: n,
			Type: pub.Type(), Bits: keyBits(pub), Fingerprint: ssh.FingerprintSHA256(pub), Comment: &c, Options: opts})
	}
	if err := sc.Err(); err != nil {
		recs = append(recs, akRecord{Kind: "error", User: a.name, UID: intp(a.uid), File: p, Error: "stopped reading: " + oneLine(err.Error())})
	}
	if int64(len(data)) >= maxAuthKeysBytes {
		recs = append(recs, akRecord{Kind: "error", User: a.name, UID: intp(a.uid), File: p, Error: "file larger than 1 MiB; rest not read"})
	}
	return recs, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// keyBits reports the key size, or 0 when the type has no meaningful size.
func keyBits(pub ssh.PublicKey) int {
	if cert, ok := pub.(*ssh.Certificate); ok {
		pub = cert.Key
	}
	cpk, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		if strings.Contains(pub.Type(), "ed25519") {
			return 256
		}
		return 0
	}
	switch k := cpk.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	case *dsa.PublicKey:
		return k.P.BitLen()
	}
	return 0
}

// authorizedKeysFiles extracts the AuthorizedKeysFile patterns from sshd -T
// output.
func authorizedKeysFiles(cfg []byte) []string {
	return strings.Fields(sshdKeyword(cfg, "authorizedkeysfile"))
}

// sshdKeyword returns the value of one keyword in sshd -T output.
func sshdKeyword(cfg []byte, kw string) string {
	for _, line := range strings.Split(string(cfg), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && k == kw {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// authorizedKeysTool asks the root report service first; without it,
// agent-ro scans what it can read and marks the rest unreadable.
func (h *Helper) authorizedKeysTool(ctx context.Context, w io.Writer) error {
	if ok, err := h.askReport(ctx, protocol.ToolAuthorizedKeys, w); ok || err != nil {
		return err
	}
	cfg, _ := h.sshdT(ctx) // usually fails as agent-ro; defaults apply
	return h.writeAuthorizedKeys(ctx, w, "agent-ro", cfg)
}
