// Package pathpolicy decides which absolute paths a tool may read.
//
// The same rules run twice: on the server (against the requested path, before
// anything leaves) and in the helper on the target (against the path after
// symlinks are resolved on the real filesystem). Deny always wins over allow.
package pathpolicy

import (
	"path"
	"strings"
)

// Policy is an allow-prefix list plus deny patterns.
type Policy struct {
	// Allow lists directory prefixes, each ending in "/", e.g. "/var/log/".
	Allow []string `json:"allow" yaml:"allow"`
	// Deny lists patterns. A pattern ending in "/" denies a whole subtree.
	// A pattern starting with "**/" matches that glob against the final path
	// element at any depth; with more than one element ("**/a/b*") it matches
	// that run of elements anywhere in the path and denies everything below.
	// "**/" matching is case-insensitive (NTFS evidence mounted on Linux keeps
	// Windows' mixed case). Anything else is matched with path.Match against
	// the full path.
	Deny []string `json:"deny" yaml:"deny"`
}

// Default is the built-in policy. It is deliberately narrow.
func Default() Policy {
	return Policy{
		Allow: []string{"/var/log/", "/etc/"},
		Deny: []string{
			"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
			"/etc/sudoers", "/etc/sudoers.d/",
			"/etc/ssh/", "/etc/ssl/private/", "/etc/pki/tls/private/",
			"/etc/ssh-mcp/",
			"/etc/security/opasswd",
			"/etc/letsencrypt/",
			"/var/log/btmp", "/var/log/audit/",
			"**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx",
			"**/id_rsa*", "**/id_ecdsa*", "**/id_ed25519*", "**/id_dsa*",
			"**/.netrc", "**/.pgpass", "**/.my.cnf", "**/credentials",
			"**/*.kdbx", "**/*secret*", "**/*password*", "**/*token*",
			// Windows (offline evidence mounts and Windows targets):
			// credential stores, password hashes and memory images.
			// Linux evidence mounted under /forensics/<case>/<label>/: the absolute
			// rules above only match the forensic host's own files.
			"**/etc/shadow", "**/etc/shadow-", "**/etc/gshadow", "**/etc/gshadow-",
			"**/etc/security/opasswd", "**/etc/ssh/ssh_host_*_key",
			"**/etc/ssl/private", "**/etc/pki/tls/private", "**/etc/letsencrypt",
			"**/var/log/btmp*", "**/*.keytab", "**/var/lib/sss/secrets",
			"**/system32/config/sam*", "**/system32/config/security*",
			"**/system32/config/regback/sam*", "**/system32/config/regback/security*",
			"**/ntds.dit", "**/microsoft/protect", "**/microsoft/credentials", "**/microsoft/vault",
			"**/user data/*/login data*", "**/user data/*/cookies*", "**/user data/*/network/cookies*",
			"**/user data/*/web data*", "**/user data/local state",
			"**/key4.db", "**/logins.json", "**/cookies.sqlite",
			"**/pagefile.sys", "**/hiberfil.sys", "**/swapfile.sys",
			"**/unattend*.xml", "**/autounattend.xml",
			// NTFS 8.3 short names ("LOGIND~1") reach long-named files
			// without matching the rules above.
			"**/*~[0-9]*",
		},
	}
}

// DefaultWindows is the built-in policy for Windows hosts. Paths are in the
// form winssm.CleanPath produces: "/c/inetpub/...", lower case. It covers
// logs, IIS content and configuration, scheduled task XML and temp; user
// profiles and ProgramData must be granted explicitly (windows_paths.allow).
func DefaultWindows() Policy {
	return Policy{
		Allow: []string{
			"/c/inetpub/", "/c/windows/system32/logfiles/", "/c/windows/logs/",
			"/c/windows/system32/inetsrv/config/", "/c/windows/system32/tasks/",
			"/c/windows/temp/", "/c/programdata/amazon/",
		},
		Deny: Default().Deny,
	}
}

// Clean normalises p (absolute, no "..", no trailing slash except root).
// It returns "" if p is not absolute.
func Clean(p string) string {
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	return path.Clean(p)
}

// Allowed reports whether the cleaned absolute path p may be read.
// isDir must be true when p names a directory (used for list_dir, so that
// the allow prefix itself, e.g. "/var/log", is listable).
//
// An allow entry without wildcards is a directory prefix. An entry with
// wildcards (* ? [) matches path elements one by one, as path.Match does
// (a wildcard never matches "/"): ending in "/" it allows that tree
// ("/home/*/public_html/"), otherwise exactly the matching files
// ("/home/*/.ssh/authorized_keys"). The directories leading to a wildcard
// entry are listable, and a listing shows only what is allowed, so
// "/home/x" then shows ".ssh" and nothing else.
func (pol Policy) Allowed(p string, isDir bool) bool {
	c := Clean(p)
	if c == "" {
		return false
	}
	if pol.denied(c) {
		return false
	}
	for _, a := range pol.Allow {
		if hasGlob(a) {
			if globAllowed(a, c, isDir) {
				return true
			}
			continue
		}
		a = strings.TrimSuffix(a, "/")
		if a == "" { // "/" as an allow prefix
			return true
		}
		if strings.HasPrefix(c, a+"/") {
			return true
		}
		if isDir && c == a {
			return true
		}
	}
	return false
}

func hasGlob(a string) bool { return strings.ContainsAny(a, "*?[") }

func globAllowed(a, c string, isDir bool) bool {
	tree := strings.HasSuffix(a, "/")
	pe := strings.Split(strings.Trim(a, "/"), "/")
	el := strings.Split(strings.TrimPrefix(c, "/"), "/")
	if c == "/" {
		return isDir // the root leads to every entry
	}
	n := len(el)
	if n > len(pe) {
		n = len(pe)
	}
	for i := 0; i < n; i++ {
		if ok, err := path.Match(pe[i], el[i]); err != nil || !ok {
			return false
		}
	}
	switch {
	case len(el) < len(pe):
		return isDir // a directory on the way to the entry
	case len(el) == len(pe):
		return tree == isDir // a tree entry's own directory, or an exact entry's file
	default:
		return tree // below a tree entry
	}
}

func (pol Policy) denied(c string) bool {
	base := path.Base(c)
	lowerBase := strings.ToLower(base)
	for _, d := range pol.Deny {
		switch {
		case strings.HasPrefix(d, "**/") && strings.Contains(strings.TrimPrefix(d, "**/"), "/"):
			if matchRun(strings.ToLower(strings.TrimPrefix(d, "**/")), strings.ToLower(c)) {
				return true
			}
		case strings.HasPrefix(d, "**/"):
			pat := strings.ToLower(strings.TrimPrefix(d, "**/"))
			if ok, _ := path.Match(pat, lowerBase); ok {
				return true
			}
			// A denied name anywhere in the path denies everything below it
			// (e.g. a directory called "secrets").
			for _, el := range strings.Split(strings.TrimPrefix(c, "/"), "/") {
				if ok, _ := path.Match(pat, strings.ToLower(el)); ok {
					return true
				}
			}
		case strings.HasSuffix(d, "/"):
			dd := strings.TrimSuffix(d, "/")
			if c == dd || strings.HasPrefix(c, dd+"/") {
				return true
			}
		default:
			if ok, _ := path.Match(d, c); ok {
				return true
			}
		}
	}
	return false
}

// matchRun reports whether the multi-element glob pat matches any run of
// consecutive elements of the cleaned absolute path c. A match on a prefix
// of c also denies everything below it.
func matchRun(pat, c string) bool {
	pe := strings.Split(strings.Trim(pat, "/"), "/")
	el := strings.Split(strings.TrimPrefix(c, "/"), "/")
	for i := 0; i+len(pe) <= len(el); i++ {
		ok := true
		for j, p := range pe {
			if m, _ := path.Match(p, el[i+j]); !m {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
