package winssm

import "testing"

func TestCleanPath(t *testing.T) {
	good := map[string][2]string{
		`C:\inetpub\logs\LogFiles\W3SVC1\u_ex261209.log`: {`C:\inetpub\logs\LogFiles\W3SVC1\u_ex261209.log`, "/c/inetpub/logs/logfiles/w3svc1/u_ex261209.log"},
		`c:/Windows/Temp`:                   {`C:\Windows\Temp`, "/c/windows/temp"},
		`C:\`:                               {`C:\`, "/c"},
		`D:\data\`:                          {`D:\data`, "/d/data"},
		`C:\$Recycle.Bin\S-1-5-21-1`:        {`C:\$Recycle.Bin\S-1-5-21-1`, "/c/$recycle.bin/s-1-5-21-1"},
		`C:\Users\Administrator\NTUSER.DAT`: {`C:\Users\Administrator\NTUSER.DAT`, "/c/users/administrator/ntuser.dat"},
	}
	for in, want := range good {
		w, p, err := CleanPath(in)
		if err != nil || w != want[0] || p != want[1] {
			t.Errorf("CleanPath(%q) = %q %q %v, want %q %q", in, w, p, err, want[0], want[1])
		}
	}
	bad := []string{
		"", `inetpub\x`, `\inetpub`, `\\server\share\x`, `\\?\C:\Windows\System32\config\SAM`, `\\.\PhysicalDrive0`,
		`//?/C:/x`, `C:x`, `C:\x\..\Windows`, `C:\x\.\y`, `C:\Windows\System32\config\SAM.`, `C:\a\b `, `C:\a\ b`,
		`C:\x\file.txt:secret`, `C:\x\file.txt::$DATA`, `C:\x\*.log`, `C:\x\a?b`, `C:\x\a"b`, `C:\x\a|b`, `C:\x\a<b`,
		`C:\x\CON`, `C:\x\nul.txt`, `C:\x\COM1.log`, `C:\x\LPT9`, `C:\x\conin$`, `C:\PROGRA~1\x`, `C:\x\a%PATH%`,
		"C:\\x\\a\x00b", "C:\\x\\a\nb", "C:\\x\\a`b", `C:\x\\y`, "C:\\x\uff3cy", "C:\\x\u2215y", "C:\\x\uff1astream",
	}
	for _, in := range bad {
		if w, p, err := CleanPath(in); err == nil {
			t.Errorf("CleanPath(%q) accepted as %q %q", in, w, p)
		}
	}
}

func FuzzCleanPath(f *testing.F) {
	for _, s := range []string{`C:\inetpub\x.log`, `\\?\C:\x`, `C:\a\..\b`, `C:\x:y`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		w, p, err := CleanPath(s)
		if err != nil {
			return
		}
		// Anything accepted must survive a second pass unchanged and must
		// match the pattern SSM enforces.
		w2, p2, err := CleanPath(w)
		if err != nil || w2 != w || p2 != p {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", s, w, w2, err)
		}
		if !patterns[winPathPattern].MatchString(w) {
			t.Fatalf("accepted %q fails the document pattern", w)
		}
	})
}
