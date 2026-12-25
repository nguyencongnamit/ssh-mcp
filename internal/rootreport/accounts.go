package rootreport

import (
	"bufio"
	"bytes"
	"io"
	"path"
	"strconv"
	"strings"
)

// Account is one /etc/passwd entry.
type Account struct {
	Name  string
	UID   uint32
	GID   uint32
	Home  string
	Shell string
}

// parseAccounts reads the account database (/etc/passwd: names, uids, homes, shells; it holds no passwords). Entries with a relative or unclean home
// keep it as "" so no file under them is ever read.
func parseAccounts(r io.Reader) []Account {
	var out []Account
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 4096)
	for sc.Scan() && len(out) < maxAccounts {
		f := strings.Split(sc.Text(), ":")
		if len(f) != 7 || f[0] == "" || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], "+") || strings.HasPrefix(f[0], "-") {
			continue
		}
		uid, err1 := strconv.ParseUint(f[2], 10, 32)
		gid, err2 := strconv.ParseUint(f[3], 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		home := f[5]
		if !strings.HasPrefix(home, "/") || path.Clean(home) != home || home == "/" {
			home = ""
		}
		out = append(out, Account{Name: f[0], UID: uint32(uid), GID: uint32(gid), Home: home, Shell: f[6]})
	}
	return out
}

// names maps uids to account names.
func names(accts []Account) map[uint32]string {
	m := map[uint32]string{}
	for _, a := range accts {
		if _, dup := m[a.UID]; !dup {
			m[a.UID] = a.Name
		}
	}
	return m
}

func userName(m map[uint32]string, uid uint32) string {
	if n, ok := m[uid]; ok {
		return n
	}
	return strconv.FormatUint(uint64(uid), 10)
}

// loginShell reports whether shell lets the account log in.
func loginShell(shell string) bool {
	base := path.Base(shell)
	return shell != "" && base != "nologin" && base != "false" && base != "sync" && base != "halt" && base != "shutdown"
}

// printable makes untrusted bytes safe for one line of text output:
// control characters become \xNN.
func printable(b []byte) string {
	var s strings.Builder
	for _, c := range string(bytes.ToValidUTF8(b, []byte("?"))) {
		switch {
		case c == '\t':
			s.WriteString(`\t`)
		case c < 0x20 || c == 0x7f:
			s.WriteString(`\x` + strconv.FormatInt(int64(c)+0x100, 16)[1:])
		default:
			s.WriteRune(c)
		}
	}
	return s.String()
}
