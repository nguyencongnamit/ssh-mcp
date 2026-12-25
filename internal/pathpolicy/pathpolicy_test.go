package pathpolicy

import (
	"strings"
	"testing"
)

func TestDefaultPolicy(t *testing.T) {
	p := Default()
	allow := []struct {
		path  string
		isDir bool
	}{
		{"/var/log/syslog", false},
		{"/var/log/nginx/access.log", false},
		{"/var/log", true},
		{"/etc/nginx/nginx.conf", false},
		{"/etc/os-release", false},
		{"/etc/hosts", false},
	}
	for _, c := range allow {
		if !p.Allowed(c.path, c.isDir) {
			t.Errorf("%s should be allowed", c.path)
		}
	}
	deny := []string{
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/90-cloud",
		"/etc/ssh/sshd_config", "/etc/ssh/ssh_host_ed25519_key",
		"/etc/ssl/private/server.key", "/etc/app/.env", "/etc/app/.env.production",
		"/etc/app/tls.pem", "/etc/app/conf.d/secrets/db.yml", "/etc/app/api_token",
		"/etc/app/DB_PASSWORD", "/var/log/audit/audit.log", "/var/log/btmp",
		"/etc/ssh-mcp/helper-policy.json",
		// outside allow prefixes
		"/root/.bash_history", "/home/ubuntu/.ssh/authorized_keys", "/proc/1/environ",
		"/var/lib/app/data.db", "/", "/var/logevil/x", "/etcetera/x",
		// traversal
		"/var/log/../../etc/shadow", "/var/log/../lib/app/x",
		// relative
		"var/log/syslog", "",
		// list the deny subtree itself
	}
	for _, d := range deny {
		if p.Allowed(d, false) {
			t.Errorf("%s should be denied", d)
		}
	}
	if p.Allowed("/etc/ssh", true) {
		t.Error("/etc/ssh dir should be denied")
	}
	if p.Allowed("/etc", false) {
		t.Error("/etc as a file should not be allowed (prefix match needs a child)")
	}
}

func TestDenyWinsOverAllow(t *testing.T) {
	p := Policy{Allow: []string{"/"}, Deny: []string{"/etc/shadow"}}
	if p.Allowed("/etc/shadow", false) {
		t.Fatal("deny must win")
	}
	if !p.Allowed("/srv/app/app.log", false) {
		t.Fatal("root allow should allow other paths")
	}
}

func TestWindowsEvidenceDenies(t *testing.T) {
	p := Policy{Allow: []string{"/forensics/"}, Deny: Default().Deny}
	root := "/forensics/case1/c"
	deny := []string{
		root + "/Windows/System32/config/SAM",
		root + "/Windows/System32/config/SAM.LOG1",
		root + "/WINDOWS/system32/CONFIG/security",
		root + "/Windows/System32/config/RegBack/SAM",
		root + "/Windows/NTDS/ntds.dit",
		root + "/Users/Administrator/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/abcd",
		root + "/Users/Administrator/AppData/Local/Microsoft/Credentials/ABC",
		root + "/Users/Administrator/AppData/Local/Microsoft/Vault/x",
		root + "/Users/Administrator/AppData/Local/Google/Chrome/User Data/Default/Login Data",
		root + "/Users/Administrator/AppData/Local/Microsoft/Edge/User Data/Default/Network/Cookies",
		root + "/Users/Administrator/AppData/Local/Microsoft/Edge/User Data/Local State",
		root + "/Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/logins.json",
		root + "/pagefile.sys", root + "/hiberfil.sys",
		root + "/Windows/Panther/unattend.xml",
		root + "/Users/ADMINI~1/AppData/Local/Google/Chrome/USERDA~1/Default/LOGIND~1",
	}
	for _, d := range deny {
		if p.Allowed(d, false) {
			t.Errorf("%s should be denied", d)
		}
	}
	allow := []string{
		root + "/Windows/System32/config/SYSTEM",
		root + "/Windows/System32/config/SOFTWARE",
		root + "/Windows/System32/winevt/Logs/Security.evtx",
		root + "/inetpub/logs/LogFiles/W3SVC1/u_ex261209.log",
		root + "/inetpub/wwwroot/site/web.config",
		root + "/Users/Administrator/NTUSER.DAT",
		root + "/Users/Administrator/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
	}
	for _, a := range allow {
		if !p.Allowed(a, false) {
			t.Errorf("%s should be allowed", a)
		}
	}
	// The Windows rules must not catch Linux paths with similar names.
	lin := Default()
	for _, a := range []string{"/etc/security/limits.conf", "/var/log/sam.log"} {
		if !lin.Allowed(a, false) {
			t.Errorf("%s should stay allowed on Linux", a)
		}
	}
}

func TestLinuxEvidenceDenies(t *testing.T) {
	pol := Policy{Allow: []string{"/forensics/"}, Deny: Default().Deny}
	ev := "/forensics/case-1/root"
	for _, p := range []string{
		ev + "/etc/shadow", ev + "/etc/gshadow-", ev + "/etc/security/opasswd",
		ev + "/etc/ssh/ssh_host_ed25519_key", ev + "/etc/ssl/private/site.key",
		ev + "/etc/ssl/private/x", ev + "/etc/letsencrypt/live/a/privkey.pem",
		ev + "/var/log/btmp", ev + "/var/log/btmp.1", ev + "/etc/krb5.keytab",
		ev + "/home/u/.ssh/id_ed25519", ev + "/root/.ssh/id_rsa", ev + "/srv/app/.env",
	} {
		if pol.Allowed(p, false) {
			t.Errorf("%s allowed, want denied", p)
		}
	}
	// What an investigation needs stays readable.
	for _, p := range []string{
		ev + "/var/log/auth.log", ev + "/var/log/secure", ev + "/var/log/journal/x/system.journal",
		ev + "/etc/passwd", ev + "/etc/group", ev + "/etc/sudoers", ev + "/etc/sudoers.d/90-cloud",
		ev + "/etc/ssh/sshd_config", ev + "/etc/ssh/ssh_host_ed25519_key.pub",
		ev + "/root/.ssh/authorized_keys", ev + "/home/u/.bash_history", ev + "/etc/crontab",
		ev + "/var/spool/cron/crontabs/root", ev + "/etc/systemd/system/x.service",
		ev + "/etc/ld.so.preload", ev + "/var/log/wtmp", ev + "/var/log/lastlog",
	} {
		if !pol.Allowed(p, false) {
			t.Errorf("%s denied, want allowed", p)
		}
	}
}

func TestGlobAllow(t *testing.T) {
	p := Policy{Allow: []string{"/home/*/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys2", "/srv/*/htdocs/"}, Deny: Default().Deny}
	for _, c := range []struct {
		path  string
		isDir bool
		want  bool
	}{
		{"/home/alice/.ssh/authorized_keys", false, true},
		{"/home/alice/.ssh/authorized_keys2", false, true},
		{"/home/alice/.ssh", true, true}, // on the way: listable
		{"/home/alice", true, true},
		{"/home", true, true},
		{"/", true, true},
		{"/home/alice/.ssh/id_ed25519", false, false}, // not allowed, and denied anyway
		{"/home/alice/.ssh/known_hosts", false, false},
		{"/home/alice/.bashrc", false, false},
		{"/home/alice/docs", true, false},
		{"/home/alice/.ssh/authorized_keys", true, false}, // exact entries are files
		{"/home/alice/.ssh", false, false},
		{"/home/a/b/.ssh/authorized_keys", false, false}, // * is one element
		{"/home/alice/.ssh/authorized_keys/x", false, false},
		{"/home/../etc/shadow", false, false},
		{"/home/alice/../../etc/passwd", false, false},
		{"/srv/site/htdocs/index.php", false, true},
		{"/srv/site/htdocs/up/a.php", false, true},
		{"/srv/site/htdocs", true, true},
		{"/srv/site/htdocs", false, false},
		{"/srv/site/htdocs/.env", false, false}, // deny list still wins
		{"/srv/site/backup.sql", false, false},
		{"/srv/site", true, true},
		{"/etc", true, false},
		{"/", false, false},
	} {
		if got := p.Allowed(c.path, c.isDir); got != c.want {
			t.Errorf("Allowed(%q, dir=%v) = %v, want %v", c.path, c.isDir, got, c.want)
		}
	}
	// A malformed pattern allows nothing.
	if (Policy{Allow: []string{"/home/[/x"}}).Allowed("/home/[/x", false) {
		t.Error("bad pattern allowed")
	}
}

func FuzzGlobAllow(f *testing.F) {
	f.Add("/home/alice/.ssh/authorized_keys", false)
	f.Add("/home/alice/.ssh/id_rsa", false)
	f.Add("/home/../etc/shadow", false)
	p := Policy{Allow: []string{"/home/*/.ssh/authorized_keys"}, Deny: Default().Deny}
	f.Fuzz(func(t *testing.T, s string, isDir bool) {
		if !p.Allowed(s, isDir) {
			return
		}
		c := Clean(s)
		el := strings.Split(strings.TrimPrefix(c, "/"), "/")
		switch {
		case isDir && len(el) <= 3 && (c == "/" || el[0] == "home") && (len(el) < 3 || el[2] == ".ssh"):
		case !isDir && len(el) == 4 && el[0] == "home" && el[2] == ".ssh" && el[3] == "authorized_keys":
		default:
			t.Fatalf("allowed %q (dir=%v)", s, isDir)
		}
	})
}
