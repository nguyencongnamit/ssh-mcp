package helper

// Collector tools: packages, sshd_effective and reboot_required. Each one
// runs a fixed argv or reads fixed system files and prints machine-readable
// output. None of them takes a path or any other free-form argument.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// sysPath maps a fixed absolute system path into SysRoot (tests only).
func (h *Helper) sysPath(p string) string {
	if h.SysRoot == "" {
		return p
	}
	return filepath.Join(h.SysRoot, p)
}

// capture runs a fixed command and returns its stdout and stderr (each
// capped at MaxFileBytes) and the run error, without writing to the tool
// output. A missing binary is returned as an error from resolveBin.
func (h *Helper) capture(ctx context.Context, name string, argv ...string) ([]byte, []byte, error) {
	cmd, err := h.command(ctx, name, argv...)
	if err != nil {
		return nil, nil, err
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = newCapWriter(&stdout, protocol.MaxFileBytes)
	cmd.Stderr = newCapWriter(&stderr, 4096)
	err = cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// ------------------------------------------------------------------ packages

// pkgRow is one installed package.
type pkgRow struct{ name, version, arch, manager string }

// packages lists installed packages as TSV: name, version, arch, manager.
// dpkg-query (Debian/Ubuntu) and rpm (Amazon Linux/RHEL family) only read
// their databases; neither takes a lock for these queries.
func (h *Helper) packages(ctx context.Context, w io.Writer) error {
	var rows []pkgRow
	var notes []string
	found := false
	if out, stderr, err := h.capture(ctx, "dpkg-query", "-W",
		"--showformat=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n"); !isNotFound(err) {
		found = true
		if err != nil {
			notes = append(notes, fmt.Sprintf("dpkg-query: %v %s", err, firstLine(stderr)))
		}
		rows = append(rows, parseDpkg(out)...)
	}
	if out, stderr, err := h.capture(ctx, "rpm", "-qa", "--queryformat",
		"%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\t%{ARCH}\n"); !isNotFound(err) {
		found = true
		if err != nil {
			notes = append(notes, fmt.Sprintf("rpm: %v %s", err, firstLine(stderr)))
		}
		rows = append(rows, parseRPM(out)...)
	}
	if ctx.Err() != nil {
		notes = append(notes, "timed out; list may be incomplete")
	}
	if !found {
		fmt.Fprintln(w, "# unavailable: neither dpkg-query nor rpm was found in the trusted system directories")
		return nil
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].name != rows[j].name {
			return rows[i].name < rows[j].name
		}
		return rows[i].arch < rows[j].arch
	})
	for _, n := range notes {
		fmt.Fprintf(w, "# note: %s\n", oneLine(n))
	}
	fmt.Fprintln(w, "name\tversion\tarch\tmanager")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.name, r.version, r.arch, r.manager)
	}
	return nil
}

func isNotFound(err error) bool { return errors.Is(err, errBinNotFound) }

// parseDpkg keeps packages whose status abbreviation says installed
// (second character 'i'): "ii ", "hi ", "iU"... are reported as installed by
// dpkg only when that column is 'i'.
func parseDpkg(out []byte) []pkgRow {
	var rows []pkgRow
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 || len(f[0]) < 2 || f[0][1] != 'i' || f[1] == "" {
			continue
		}
		rows = append(rows, pkgRow{clean(f[1]), clean(f[2]), clean(f[3]), "dpkg"})
	}
	return rows
}

func parseRPM(out []byte) []pkgRow {
	var rows []pkgRow
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || f[0] == "" {
			continue
		}
		rows = append(rows, pkgRow{clean(f[0]), clean(f[1]), clean(f[2]), "rpm"})
	}
	return rows
}

// clean keeps a field on one TSV cell.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// ------------------------------------------------------------ sshd_effective

var opensshVersionRe = regexp.MustCompile(`OpenSSH_[0-9][0-9A-Za-z.]*`)

// sshdVersion returns "OpenSSH_x.yPz", or "". OpenSSH before 9.x has no -V:
// it prints "unknown option" and its usage text, which carries the version,
// and exits non-zero (8.9 does this). The exit status is ignored on purpose.
func (h *Helper) sshdVersion(ctx context.Context) string {
	out, stderr, err := h.capture(ctx, "sshd", "-V")
	if isNotFound(err) {
		return ""
	}
	return opensshVersionRe.FindString(string(out) + string(stderr))
}

// sshdT runs `sshd -T` (fixed argv: test mode, print the effective config
// and exit). It only reads the configuration and host keys.
func (h *Helper) sshdT(ctx context.Context) ([]byte, error) {
	out, stderr, err := h.capture(ctx, "sshd", "-T")
	if err != nil {
		msg := firstLine(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return out, nil
}

// writeSSHDEffective prints the effective sshd configuration as produced by
// sshd -T: one "keyword value" per line, lower-case keywords, sorted.
func writeSSHDEffective(w io.Writer, source, version string, cfg []byte) {
	fmt.Fprintf(w, "# source: %s\n", source)
	if version != "" {
		fmt.Fprintf(w, "# version: %s\n", version)
	}
	lines := strings.Split(strings.TrimSpace(string(cfg)), "\n")
	sort.Strings(lines)
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			fmt.Fprintln(w, l)
		}
	}
}

// sshdEffective asks the root report service first, then tries sshd -T as
// agent-ro, and otherwise answers "unavailable" (exit 0) instead of failing.
func (h *Helper) sshdEffective(ctx context.Context, w io.Writer) error {
	if ok, err := h.askReport(ctx, protocol.ToolSSHDEffective, w); ok || err != nil {
		return err
	}
	version := h.sshdVersion(ctx)
	cfg, err := h.sshdT(ctx)
	if err == nil {
		writeSSHDEffective(w, "agent-ro", version, cfg)
		return nil
	}
	fmt.Fprintln(w, "# source: agent-ro")
	if version != "" {
		fmt.Fprintf(w, "# version: %s\n", version)
	}
	fmt.Fprintf(w, "# unavailable: sshd -T needs root on this host (sshd said: %q). "+
		"Enable the root report service (ROOT_REPORTS=1, see docs/tools.md#root-reports).\n", oneLine(err.Error()))
	return nil
}

// ----------------------------------------------------------- reboot_required

type rebootReport struct {
	RebootRequired        bool     `json:"reboot_required"`
	RebootRequiredFile    bool     `json:"reboot_required_file"`
	Packages              []string `json:"reboot_required_packages"`
	RunningKernel         string   `json:"running_kernel"`
	NewestInstalledKernel string   `json:"newest_installed_kernel,omitempty"`
	InstalledKernels      []string `json:"installed_kernels"`
	KernelUpdatePending   *bool    `json:"kernel_update_pending"`
	Notes                 []string `json:"notes,omitempty"`
}

// rebootRequired reads /run/reboot-required(.pkgs) (Debian/Ubuntu) and
// compares the running kernel with the newest one in /boot and /lib/modules.
func (h *Helper) rebootRequired(w io.Writer) error {
	r := rebootReport{Packages: []string{}, InstalledKernels: []string{}}
	for _, p := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if fi, err := os.Stat(h.sysPath(p)); err == nil && fi.Mode().IsRegular() {
			r.RebootRequiredFile = true
			if b, err := readCapped(h.sysPath(p+".pkgs"), 64*1024); err == nil {
				r.Packages = uniqueLines(b)
			}
			break
		}
	}
	if b, err := readCapped(h.sysPath("/proc/sys/kernel/osrelease"), 256); err == nil {
		r.RunningKernel = strings.TrimSpace(string(b))
	}
	r.InstalledKernels = h.installedKernels()
	if len(r.InstalledKernels) > 0 {
		r.NewestInstalledKernel = r.InstalledKernels[len(r.InstalledKernels)-1]
	}
	if r.RunningKernel != "" && r.NewestInstalledKernel != "" {
		pending := compareVersions(r.NewestInstalledKernel, r.RunningKernel) > 0
		r.KernelUpdatePending = &pending
	} else {
		r.Notes = append(r.Notes, "no installed kernel found under /boot or /lib/modules (container, or kernel managed outside the OS)")
	}
	if !r.RebootRequiredFile && !fileExists(h.sysPath("/etc/debian_version")) {
		r.Notes = append(r.Notes, "this distribution does not use /run/reboot-required; only the kernel comparison applies")
	}
	r.RebootRequired = r.RebootRequiredFile || (r.KernelUpdatePending != nil && *r.KernelUpdatePending)
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

func readCapped(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func uniqueLines(b []byte) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

// kernelNameRe accepts kernel release strings as they appear in /boot and
// /lib/modules ("6.8.0-45-generic", "6.1.112-122.189.amzn2023.x86_64").
var kernelNameRe = regexp.MustCompile(`^[0-9][0-9A-Za-z._+~-]{0,127}$`)

// installedKernels returns kernel releases found as /boot/vmlinuz-<rel> or
// /lib/modules/<rel> (with a kernel image or modules.dep), oldest first.
func (h *Helper) installedKernels() []string {
	set := map[string]bool{}
	if ents, err := os.ReadDir(h.sysPath("/boot")); err == nil {
		for _, e := range ents {
			if rel, ok := strings.CutPrefix(e.Name(), "vmlinuz-"); ok && kernelNameRe.MatchString(rel) {
				set[rel] = true
			}
		}
	}
	for _, dir := range []string{"/lib/modules", "/usr/lib/modules"} {
		ents, err := os.ReadDir(h.sysPath(dir))
		if err != nil {
			continue
		}
		for _, e := range ents {
			rel := e.Name()
			if !e.IsDir() || !kernelNameRe.MatchString(rel) {
				continue
			}
			base := h.sysPath(filepath.Join(dir, rel))
			if fileExists(filepath.Join(base, "vmlinuz")) || fileExists(filepath.Join(base, "modules.dep")) {
				set[rel] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return compareVersions(out[i], out[j]) < 0 })
	return out
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// compareVersions compares release strings segment by segment, numbers
// numerically and everything else lexically (rpmvercmp-like).
func compareVersions(a, b string) int {
	sa, sb := versionSegments(a), versionSegments(b)
	for i := 0; i < len(sa) && i < len(sb); i++ {
		x, y := sa[i], sb[i]
		xn, yn := isDigits(x), isDigits(y)
		switch {
		case xn && yn:
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return sign(len(x) - len(y))
			}
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		case xn:
			return 1 // numeric segments sort after alphabetic ones
		case yn:
			return -1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return sign(len(sa) - len(sb))
}

func versionSegments(s string) []string {
	var segs []string
	cur := ""
	kind := 0 // 1 digit, 2 alpha
	for _, r := range s {
		k := 0
		switch {
		case r >= '0' && r <= '9':
			k = 1
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			k = 2
		}
		if k != kind && cur != "" {
			segs = append(segs, cur)
			cur = ""
		}
		kind = k
		if k != 0 {
			cur += string(r)
		}
	}
	if cur != "" {
		segs = append(segs, cur)
	}
	return segs
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	}
	return 0
}
