package sandbox

import (
	"bufio"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/inventory"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/transport"
)

// SFTPUser is the read-only SFTP account on targets. Its sshd ForceCommand
// is "ssh-mcp-helper --sftp", which hides every path the policy denies, so
// the mirror never contains denied files in the first place.
const SFTPUser = "agent-sftp"

var (
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	profileRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// Mirrors keeps one read-only sshfs mount per allowed prefix per host, under
// Root/<host-id>/<prefix>.
//
// Mount certificates are short-lived and rewritten on a timer so sshfs's
// reconnect finds a valid one. A mirror idle for IdleTimeout is unmounted and
// its refresh stops; Allowed (the global kill switch) is checked on every
// refresh, and a false answer unmounts everything. Every certificate issued
// is reported through OnIssue so it lands in the audit log.
type Mirrors struct {
	Root     string   // e.g. /var/lib/ssh-mcp/mirrors
	StateDir string   // key/cert files, 0700
	Prefixes []string // remote directories to mirror, e.g. /var/log/
	// TagPrefixes adds directories for hosts carrying a tag, e.g. /forensics/
	// only on hosts tagged role=forensics. Other hosts never mount them.
	TagPrefixes []TagPrefix
	// Optional prefixes (sandbox.evidence_paths) are mounted where the
	// host's own floor allows them and skipped, not fatal, where it does
	// not. They must also be in Prefixes.
	Optional     []string
	KnownHosts   string // known_hosts file keyed by host ID
	CA           *ca.CA
	DirectSource string // certificate source-address for direct hosts
	// Jump, when set, reaches jump-transport hosts through the bastion.
	Jump        *transport.JumpConfig
	IdleTimeout time.Duration
	SSHFSBin    string // default "sshfs"
	AWSBin      string // default "aws"
	Log         *slog.Logger
	// Allowed returns false when the global kill switch is set.
	Allowed func(context.Context) bool
	// OnIssue records each mirror certificate (host ID, cert serial).
	OnIssue func(ctx context.Context, hostID string, serial uint64)

	mu    sync.Mutex
	hosts map[string]*mirrorState
	stop  chan struct{}
	once  sync.Once
}

type mirrorState struct {
	mu       sync.Mutex // held while mounting this host only
	host     inventory.Host
	mounted  bool
	lastUsed time.Time
	certAt   time.Time
	// skipped holds optional prefixes the host refused (its own floor
	// does not allow them) until the next unmount.
	skipped map[string]bool
}

func (m *Mirrors) state(h inventory.Host) *mirrorState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hosts == nil {
		m.hosts = map[string]*mirrorState{}
	}
	st, ok := m.hosts[h.ID]
	if !ok {
		st = &mirrorState{host: h}
		m.hosts[h.ID] = st
	}
	return st
}

// Ensure mounts the host's mirror if needed and returns its root. Only this
// host's lock is held while mounting, so one unreachable host does not stall
// sandbox calls for other hosts.
func (m *Mirrors) Ensure(ctx context.Context, h inventory.Host) (string, error) {
	if !safeName(h.ID) {
		return "", fmt.Errorf("bad host id %q", h.ID)
	}
	if err := validateAWS(h); err != nil {
		return "", err
	}
	m.once.Do(func() {
		stop := make(chan struct{})
		m.mu.Lock()
		m.stop = stop
		m.mu.Unlock()
		go m.refreshLoop(stop)
	})
	st := m.state(h)
	st.mu.Lock()
	defer st.mu.Unlock()
	root := filepath.Join(m.Root, h.ID)
	if st.mounted && m.allMounted(h, st.skipped) {
		st.lastUsed = time.Now()
		return root, nil
	}
	if err := m.writeCert(ctx, h); err != nil {
		return "", err
	}
	st.certAt = time.Now()
	for _, p := range m.PrefixesFor(h) {
		mnt := m.mountpoint(h.ID, p)
		if isMountpoint(mnt) || st.skipped[p] {
			continue
		}
		if err := os.MkdirAll(mnt, 0o755); err != nil {
			return "", err
		}
		argv, err := m.sshfsArgs(h, p, mnt)
		if err != nil {
			return "", err
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		out, err := exec.CommandContext(cctx, argv[0], argv[1:]...).CombinedOutput()
		cancel()
		if err != nil && m.optional(p) && ctx.Err() == nil {
			if st.skipped == nil {
				st.skipped = map[string]bool{}
			}
			st.skipped[p] = true
			if m.Log != nil {
				m.Log.Info("optional mirror path not served by host", "host", h.ID, "prefix", p, "err", strings.TrimSpace(string(out)))
			}
			continue
		}
		if err != nil {
			return "", fmt.Errorf("mount %s:%s: %v: %s", h.ID, p, err, strings.TrimSpace(string(out)))
		}
	}
	st.mounted, st.lastUsed, st.host = true, time.Now(), h
	return root, nil
}

func validateAWS(h inventory.Host) error {
	if h.Region != "" && !regionRe.MatchString(h.Region) {
		return fmt.Errorf("invalid region %q", h.Region)
	}
	if h.Profile != "" && !profileRe.MatchString(h.Profile) {
		return fmt.Errorf("invalid profile %q", h.Profile)
	}
	return nil
}

func (m *Mirrors) mountpoint(id, prefix string) string {
	return filepath.Join(m.Root, id, filepath.FromSlash(strings.Trim(prefix, "/")))
}

func (m *Mirrors) optional(p string) bool {
	for _, o := range m.Optional {
		if o == p {
			return true
		}
	}
	return false
}

func (m *Mirrors) allMounted(h inventory.Host, skipped map[string]bool) bool {
	for _, p := range m.PrefixesFor(h) {
		if !skipped[p] && !isMountpoint(m.mountpoint(h.ID, p)) {
			return false
		}
	}
	return true
}

func (m *Mirrors) keyPaths(id string) (key, cert string) {
	return filepath.Join(m.StateDir, id+".key"), filepath.Join(m.StateDir, id+".key-cert.pub")
}

// writeCert issues a fresh SFTP certificate and atomically replaces the key
// and certificate files sshfs's ssh client reads on (re)connect.
func (m *Mirrors) writeCert(ctx context.Context, h inventory.Host) error {
	if err := os.MkdirAll(m.StateDir, 0o700); err != nil {
		return err
	}
	eph, err := m.CA.IssueSFTP("ssh-mcp mirror "+h.ID, transport.SourceAddress(h, transport.Sources{Direct: m.DirectSource, Jump: m.jumpSource()}))
	if err != nil {
		return err
	}
	if m.OnIssue != nil {
		m.OnIssue(ctx, h.ID, eph.Cert.Serial)
	}
	block, err := ssh.MarshalPrivateKey(eph.Key, "ssh-mcp mirror "+h.ID)
	if err != nil {
		return err
	}
	keyPath, certPath := m.keyPaths(h.ID)
	if err := atomicWrite(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		return err
	}
	return atomicWrite(certPath, ssh.MarshalAuthorizedKey(eph.Cert), 0o600)
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// refreshLoop ticks every minute so the kill switch and idle timeout act
// quickly; certificates are only renewed once a third of their life is gone.
func (m *Mirrors) refreshLoop(stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			m.refresh(context.Background())
		}
	}
}

// refresh renews certificates for active mirrors, and unmounts idle ones, or
// all of them when the kill switch is on.
func (m *Mirrors) refresh(ctx context.Context) {
	allowed := m.Allowed == nil || m.Allowed(ctx)
	idle := m.IdleTimeout
	if idle <= 0 {
		idle = 10 * time.Minute
	}
	m.mu.Lock()
	states := make([]*mirrorState, 0, len(m.hosts))
	for _, st := range m.hosts {
		states = append(states, st)
	}
	m.mu.Unlock()
	for _, st := range states {
		if !st.mu.TryLock() {
			continue // mounting right now
		}
		if st.mounted {
			if !allowed || time.Since(st.lastUsed) > idle {
				m.unmountHost(st.host.ID)
				st.mounted, st.skipped = false, nil
				m.removeKeys(st.host.ID)
			} else if time.Since(st.certAt) > m.renewAfter() {
				if err := m.writeCert(ctx, st.host); err != nil {
					if m.Log != nil {
						m.Log.Error("refresh mirror certificate", "host", st.host.ID, "err", err)
					}
				} else {
					st.certAt = time.Now()
				}
			}
		}
		st.mu.Unlock()
	}
}

func (m *Mirrors) renewAfter() time.Duration {
	if m.CA.SFTPTTL > 0 {
		return m.CA.SFTPTTL / 3
	}
	return 5 * time.Minute
}

func (m *Mirrors) removeKeys(id string) {
	k, c := m.keyPaths(id)
	os.Remove(k)
	os.Remove(c)
}

// sshfsArgs builds the mount command.
func (m *Mirrors) sshfsArgs(h inventory.Host, remote, mnt string) ([]string, error) {
	keyPath, certPath := m.keyPaths(h.ID)
	bin := m.SSHFSBin
	if bin == "" {
		bin = "sshfs"
	}
	target := SFTPUser + "@" + h.ID + ":" + remote
	opts := []string{
		"ro",
		"reconnect",
		"ServerAliveInterval=15",
		"ServerAliveCountMax=3",
		"IdentityFile=" + keyPath,
		"CertificateFile=" + certPath,
		"IdentitiesOnly=yes",
		"BatchMode=yes",
		"StrictHostKeyChecking=yes",
		"UserKnownHostsFile=" + m.KnownHosts,
		"GlobalKnownHostsFile=/dev/null",
		"HostKeyAlias=" + h.ID,
		"ControlMaster=no",
	}
	switch h.Transport {
	case "direct", "jump":
		host, port, err := net.SplitHostPort(h.Address)
		if err != nil {
			return nil, err
		}
		opts = append(opts, "Hostname="+host, "Port="+port)
		if h.Transport == "jump" {
			if m.Jump == nil {
				return nil, errors.New("jump transport not configured")
			}
			opts = append(opts, "ProxyCommand="+m.Jump.ProxyCommand())
		}
	case "ssm", "":
		if err := validateAWS(h); err != nil {
			return nil, err
		}
		aws := m.AWSBin
		if aws == "" {
			aws = "aws"
		}
		pc := aws + " ssm start-session --target %h --document-name AWS-StartSSHSession --parameters portNumber=%p"
		if h.Region != "" {
			pc += " --region " + h.Region
		}
		if h.Profile != "" {
			pc += " --profile " + h.Profile
		}
		opts = append(opts, "ProxyCommand="+pc)
	default:
		return nil, fmt.Errorf("unknown transport %q", h.Transport)
	}
	for _, o := range opts {
		if strings.ContainsAny(o, ",\n\r\t") {
			return nil, fmt.Errorf("sshfs option contains a forbidden character: %q", o)
		}
	}
	return []string{bin, target, mnt, "-o", strings.Join(opts, ",")}, nil
}

// Reset unmounts every mirror and discards its certificate. The next
// sandbox call remounts with a freshly issued certificate, so a changed path
// policy applies to mirrors at once instead of at the next renewal.
func (m *Mirrors) Reset() {
	m.mu.Lock()
	states := make([]*mirrorState, 0, len(m.hosts))
	for _, st := range m.hosts {
		states = append(states, st)
	}
	m.mu.Unlock()
	for _, st := range states {
		// Waits for a mount in progress on this host, so it cannot survive
		// the reset with the old certificate.
		st.mu.Lock()
		m.unmountHost(st.host.ID)
		m.removeKeys(st.host.ID)
		st.mounted, st.skipped = false, nil
		st.mu.Unlock()
	}
}

func (m *Mirrors) jumpSource() string {
	if m.Jump == nil {
		return ""
	}
	return m.Jump.SourceAddress
}

// Close unmounts everything.
func (m *Mirrors) Close() {
	m.mu.Lock()
	if m.stop != nil {
		close(m.stop)
		m.stop = nil
	}
	ids := make([]string, 0, len(m.hosts))
	for id := range m.hosts {
		ids = append(ids, id)
	}
	m.hosts = nil
	m.mu.Unlock()
	for _, id := range ids {
		m.unmountHost(id)
		m.removeKeys(id)
	}
}

// unmountHost unmounts every prefix that any host could have, so a host
// whose tags changed since it was mounted is still fully unmounted.
func (m *Mirrors) unmountHost(id string) {
	for _, p := range m.AllPrefixes() {
		unmount(m.mountpoint(id, p))
	}
}

// TagPrefix mirrors extra directories on hosts whose tag Tag equals Value.
type TagPrefix struct {
	Tag      string   `yaml:"tag"`
	Value    string   `yaml:"value"`
	Prefixes []string `yaml:"prefixes"`
}

// PrefixesFor returns the directories mirrored for h.
func (m *Mirrors) PrefixesFor(h inventory.Host) []string {
	out := append([]string(nil), m.Prefixes...)
	for _, tp := range m.TagPrefixes {
		if tp.Tag != "" && h.Tags[tp.Tag] == tp.Value {
			out = append(out, tp.Prefixes...)
		}
	}
	return out
}

// AllPrefixes returns every directory any host may mirror.
func (m *Mirrors) AllPrefixes() []string {
	out := append([]string(nil), m.Prefixes...)
	for _, tp := range m.TagPrefixes {
		out = append(out, tp.Prefixes...)
	}
	return out
}

func unmount(mnt string) {
	for _, b := range []string{"fusermount3", "fusermount"} {
		if err := exec.Command(b, "-u", "-z", mnt).Run(); err == nil {
			return
		}
	}
}

// isMountpoint checks /proc/self/mounts (Linux).
func isMountpoint(p string) bool {
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && unescapeMount(fields[1]) == p {
			return true
		}
	}
	return false
}

func unescapeMount(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

// ErrPrefixOutsidePolicy is returned by CheckPrefixes.
var ErrPrefixOutsidePolicy = errors.New("sandbox prefix is not inside the policy's allowed paths")

// CheckPrefixes requires every mirrored prefix to sit inside an allowed path,
// so the sandbox can never mirror more than the file tools may read.
func CheckPrefixes(prefixes, allow []string) error {
	pol := pathpolicy.Policy{Allow: allow}
	for _, p := range prefixes {
		pp := "/" + strings.Trim(p, "/")
		// Inside an allowed tree, or a directory leading to a wildcard
		// entry (the helper's listing then shows only allowed files).
		if !pol.Allowed(pp, true) {
			return fmt.Errorf("%w: %s", ErrPrefixOutsidePolicy, p)
		}
	}
	return nil
}

// EvidencePath is an extra mirror path for incident work, off unless named
// in sandbox.evidence_paths.
type EvidencePath struct {
	Prefix string   // mounted directory
	Allow  []string // added to the path policy's allow list
}

// EvidencePaths is the fixed list. The built-in deny list (private keys,
// .env, credentials, shadow) still applies inside them, and output is
// still redacted. agent-sftp reads them with its own rights only.
var EvidencePaths = map[string]EvidencePath{
	"opt":            {"/opt/", []string{"/opt/"}},
	"srv":            {"/srv/", []string{"/srv/"}},
	"var_www":        {"/var/www/", []string{"/var/www/"}},
	"var_spool_cron": {"/var/spool/cron/", []string{"/var/spool/cron/"}},
	// The .ssh directories' listings and authorized_keys, nothing else
	// under /home.
	"home_ssh": {"/home/", []string{"/home/*/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys2"}},
}

// ResolveEvidencePaths returns the mirror prefixes and allow entries for
// the named evidence paths.
func ResolveEvidencePaths(names []string) (prefixes, allow []string, err error) {
	seen := map[string]bool{}
	for _, n := range names {
		e, ok := EvidencePaths[n]
		if !ok {
			return nil, nil, fmt.Errorf("sandbox.evidence_paths: unknown %q (known: home_ssh, opt, srv, var_spool_cron, var_www)", n)
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		prefixes = append(prefixes, e.Prefix)
		allow = append(allow, e.Allow...)
	}
	return prefixes, allow, nil
}
