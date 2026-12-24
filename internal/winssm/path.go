package winssm

import (
	"errors"
	"strings"
)

// MaxPathChars bounds a Windows path argument.
const MaxPathChars = 1000

// ErrBadPath wraps every Windows path validation failure.
var ErrBadPath = errors.New("invalid windows path")

func bad(msg string) error { return errors.New(ErrBadPath.Error() + ": " + msg) }

// reserved device names (with or without an extension) open devices, not
// files, on Windows.
var reserved = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true, "conin$": true, "conout$": true, "clock$": true,
	"com0": true, "com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt0": true, "lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
	"com¹": true, "com²": true, "com³": true, "lpt¹": true, "lpt²": true, "lpt³": true,
}

// CleanPath validates a Windows path and returns it in two forms:
//
//	win:    the exact path handed to the host, "C:\dir\file.log"
//	policy: the form path rules are checked against, "/c/dir/file.log",
//	        lower-cased because NTFS names are case-insensitive.
//
// Only plain drive-letter paths are accepted. Everything Windows resolves in
// surprising ways is refused outright rather than normalised: device and
// UNC namespaces (\\?\, \\.\, \\server), alternate data streams (a second
// ':'), wildcards, "." and ".." segments, segments ending in a dot or space
// (Windows strips them, so "SAM." opens "SAM"), reserved device names, 8.3
// short names ("PROGRA~1"), control characters and empty segments. The
// script on the host repeats these checks and also refuses reparse points.
func CleanPath(p string) (win, policy string, err error) {
	if p == "" {
		return "", "", bad("empty")
	}
	if len(p) > MaxPathChars {
		return "", "", bad("too long")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", "", bad("control character")
		}
		switch r {
		// '$', '\'' and ';' stay allowed ($Recycle.Bin, real file names): the
		// value reaches the script as an environment variable and is only
		// ever used with -LiteralPath, never expanded or evaluated.
		case '<', '>', '"', '|', '?', '*', '%', '`':
			return "", "", bad("character " + string(r) + " not allowed")
		}
		if r == 0xFF1A || r == 0x2215 || r == 0x29F5 || r == 0xFE68 || r == 0xFF3C || r == 0xFF0F { // look-alike ':' '/' '\'
			return "", "", bad("look-alike separator")
		}
	}
	s := strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(s, `\\`) {
		return "", "", bad("UNC and device paths are not allowed")
	}
	if len(s) < 3 || !isLetter(s[0]) || s[1] != ':' || s[2] != '\\' {
		return "", "", bad(`must start with a drive, like C:\`)
	}
	rest := s[3:]
	if strings.Contains(rest, ":") {
		return "", "", bad("alternate data streams are not allowed")
	}
	drive := strings.ToUpper(s[:1])
	var segs []string
	if rest != "" {
		for _, seg := range strings.Split(strings.TrimSuffix(rest, `\`), `\`) {
			if err := checkSegment(seg); err != nil {
				return "", "", err
			}
			segs = append(segs, seg)
		}
	}
	win = drive + `:\` + strings.Join(segs, `\`)
	policy = "/" + strings.ToLower(drive)
	if len(segs) > 0 {
		policy += "/" + strings.ToLower(strings.Join(segs, "/"))
	}
	return win, policy, nil
}

func checkSegment(seg string) error {
	switch {
	case seg == "":
		return bad("empty path segment")
	case seg == "." || seg == "..":
		return bad("relative segments are not allowed")
	case strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " "):
		return bad("segments may not end in a dot or space")
	case strings.HasPrefix(seg, " "):
		return bad("segments may not start with a space")
	}
	base := strings.ToLower(seg)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	if reserved[strings.TrimRight(base, " ")] {
		return bad("reserved device name " + seg)
	}
	if i := strings.IndexByte(seg, '~'); i >= 0 && i+1 < len(seg) && seg[i+1] >= '0' && seg[i+1] <= '9' {
		return bad("8.3 short names are not allowed; use the long name")
	}
	if len(seg) > 255 {
		return bad("segment too long")
	}
	return nil
}

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
