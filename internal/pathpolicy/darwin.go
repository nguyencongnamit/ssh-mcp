package pathpolicy

import "strings"

// DefaultDarwin is the built-in floor for macOS hosts: logs, configuration
// and the launchd job definitions (where most macOS persistence lives).
// Paths are in their usual form: /etc and /var, not /private/etc
// (DarwinCanonical maps the resolved form back). User homes must be granted
// explicitly, and the agent's account can read little there anyway (TCC).
func DefaultDarwin() Policy {
	p := Default()
	p.Allow = []string{
		"/var/log/", "/etc/", "/Library/Logs/",
		"/Library/LaunchDaemons/", "/Library/LaunchAgents/",
		"/System/Library/LaunchDaemons/", "/System/Library/LaunchAgents/",
	}
	p.Deny = append(p.Deny,
		"/etc/master.passwd", "/etc/kcpassword",
		"**/keychains", "**/*.keychain", "**/*.keychain-db",
	)
	return p
}

// DarwinCanonical returns p with its allow prefixes and absolute deny
// patterns in the canonical form, so a policy written with /private/var
// matches the same files as one written with /var.
func (p Policy) DarwinCanonical() Policy {
	out := Policy{Allow: make([]string, len(p.Allow)), Deny: make([]string, len(p.Deny))}
	for i, a := range p.Allow {
		out.Allow[i] = DarwinCanonical(a)
	}
	for i, d := range p.Deny {
		out.Deny[i] = DarwinCanonical(d)
	}
	return out
}

// DarwinCanonical maps the /private form macOS resolves /etc, /var and
// /tmp to back to the usual names, so the same policy matches both.
func DarwinCanonical(p string) string {
	for _, d := range []string{"/private/etc", "/private/var", "/private/tmp"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return strings.TrimPrefix(p, "/private")
		}
	}
	return p
}
