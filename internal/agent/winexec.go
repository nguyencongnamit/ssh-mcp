package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/helper"
	"github.com/nguyencongnamit/ssh-mcp/internal/pathpolicy"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/winssm"
)

// The Windows agent runs the Windows catalog in Go, through Win32 and
// COM calls only (WMI only for the three fixed subscription queries in
// autoruns): no PowerShell, no process is started. The server routes
// each call by tool (route.Router.ChooseTool). Paths are checked against the
// Windows path policy the certificate carries (WinPathsExtension), never
// the Linux one. Paths take
// the same checks as the SSM documents (winssm.CleanPath: no UNC, device,
// stream, 8.3 or dot-segment paths) and reparse points are refused.

// WinTools are the tools the Windows agent runs.
var WinTools = protocol.WindowsAgentTools

// WinSys reads host state (Win32 on Windows; fakes in tests).
type WinSys interface {
	Overview() (string, error)
	Processes() ([]WinProc, error)
	Sockets() ([]WinSocket, error)
	Services() ([]WinService, error)
	WinEvents
	WinRegistry
	WinAccounts
	WinTasks
	WinFiles
	WinWMI
}

// WinExecutor is the Windows agent's executor.
type WinExecutor struct {
	Cfg   *Config
	Sys   WinSys
	Floor pathpolicy.Policy
	// OSPath maps a cleaned Windows path ("C:\inetpub\logs") to the path
	// opened (itself on Windows; a test directory in tests).
	OSPath   func(win string) string
	ReadRoot func(path string, max int64) ([]byte, error)
	// Now is the clock for incident grants (tests); nil is time.Now.
	Now func() time.Time
}

func (e *WinExecutor) prepare(t *agentproto.Task) (*pathpolicy.Policy, error) {
	if protocol.IsStreamTool(t.Tool) {
		return nil, refused("%s is an evidence tool: it streams to the evidence bucket, not as text", t.Tool)
	}
	_, paths, err := e.verify(t)
	return paths, err
}

// verify checks the task's tool and certificate and returns the
// certificate with its Windows path policy.
func (e *WinExecutor) verify(t *agentproto.Task) (*ssh.Certificate, *pathpolicy.Policy, error) {
	if !slices.Contains(WinTools, t.Tool) {
		return nil, nil, refused("%s is not on the Windows agent yet; the server runs it through the SSM documents", t.Tool)
	}
	read := e.ReadRoot
	if read == nil {
		read = ReadProtectedFile
	}
	caKeys, err := read(e.Cfg.SSHCA, 64<<10)
	if err != nil {
		return nil, nil, fmt.Errorf("SSH CA: %w", err)
	}
	auth := []byte(t.Auth + "\n")
	cert, err := helper.VerifyCert(auth, caKeys)
	if err != nil {
		return nil, nil, refused("%v", err)
	}
	if !slices.Contains(cert.ValidPrincipals, ca.PrincipalLive) {
		return nil, nil, refused("certificate is not a live-tool certificate")
	}
	paths, err := helper.CertWinPolicy(auth, caKeys)
	if err != nil {
		return nil, nil, refused("%v", err)
	}
	return cert, paths, nil
}

// winPath checks p against the floor and the certificate and returns the
// path to open.
func (e *WinExecutor) winPath(p string, isDir bool, cert *pathpolicy.Policy) (string, error) {
	win, pol, err := winssm.CleanPath(p)
	if err != nil {
		return "", refused("%v", err)
	}
	if !e.Floor.Allowed(pol, isDir) {
		return "", refused("path not allowed on this host: %s", win)
	}
	if cert != nil && !cert.Allowed(pol, isDir) {
		return "", refused("path not allowed by the server's policy: %s", win)
	}
	open := func(w string) string {
		if e.OSPath != nil {
			return e.OSPath(w)
		}
		return w
	}
	// Every component after the drive must be a plain directory (the last
	// a directory or file): no symbolic links, junctions or other reparse
	// points on the way.
	segs := strings.Split(win[3:], `\`)
	cur := win[:2]
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		cur += `\` + seg
		fi, err := os.Lstat(open(cur))
		if err != nil {
			return "", err
		}
		m := fi.Mode()
		last := i == len(segs)-1
		if m&(os.ModeSymlink|os.ModeIrregular) != 0 || (!last && !m.IsDir()) || (last && !m.IsDir() && !m.IsRegular()) {
			return "", refused("%s: a link, junction or other reparse point is on the way", win)
		}
	}
	osp := open(win)
	return osp, nil
}

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if err := protocol.DecodeStrict(raw, v); err != nil {
		return refused("invalid arguments: %v", err)
	}
	return nil
}

// RunText implements Executor.
func (e *WinExecutor) RunText(_ context.Context, t *agentproto.Task) (string, error) {
	cert, err := e.prepare(t)
	if err != nil {
		return "", err
	}
	switch t.Tool {
	case protocol.ToolHostOverview:
		if err := decodeArgs(t.Args, &struct{}{}); err != nil {
			return "", err
		}
		return e.Sys.Overview()
	case protocol.ToolPS:
		p, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		ps, err := e.Sys.Processes()
		if err != nil {
			return "", err
		}
		return formatPS(ps, p, off), nil
	case protocol.ToolListeningPorts:
		p, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		socks, err := e.Sys.Sockets()
		if err != nil {
			return "", err
		}
		ps, _ := e.Sys.Processes()
		return formatSockets(socks, ps, p["Scope"], off), nil
	case protocol.ToolServices:
		p, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		svcs, err := e.Sys.Services()
		if err != nil {
			return "", err
		}
		return formatServices(svcs, p["State"], off), nil
	case protocol.ToolEventLog:
		p, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		return formatEvents(e.Sys, p, off)
	case protocol.ToolAutoruns:
		_, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		svcs, serr := e.Sys.Services()
		return formatAutoruns(e.Sys, e.Sys, svcs, serr, off), nil
	case protocol.ToolLocalAccounts:
		_, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		return formatAccounts(e.Sys, off), nil
	case protocol.ToolDefenderStatus:
		p, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		return formatDefender(e.Sys, e.Sys, atoiIn(p["MaxDetections"], 50, 1, 500), off), nil
	case protocol.ToolScheduledTasks:
		p, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		return e.tasks(p["IncludeMicrosoft"] == "true", off), nil
	case protocol.ToolIISOverview:
		_, off, err := winParams(t.Tool, t.Args)
		if err != nil {
			return "", err
		}
		ps, _ := e.Sys.Processes()
		svcs, _ := e.Sys.Services()
		return formatIIS(e.Sys, e.Sys.Env, ps, svcs, off), nil
	case protocol.ToolListDir:
		var a protocol.DirArgs
		if err := decodeArgs(t.Args, &a); err != nil {
			return "", err
		}
		osp, err := e.winPath(a.Path, true, cert)
		if err != nil {
			return "", err
		}
		ents, err := os.ReadDir(osp)
		if err != nil {
			return "", err
		}
		win, _, _ := winssm.CleanPath(a.Path)
		var b strings.Builder
		for i, de := range ents {
			if i >= 2000 {
				fmt.Fprintf(&b, "(%d more)\n", len(ents)-i)
				break
			}
			_, pol, err := winssm.CleanPath(win + `\` + de.Name())
			if err != nil || !e.Floor.Allowed(pol, de.IsDir()) || (cert != nil && !cert.Allowed(pol, de.IsDir())) {
				continue
			}
			info, err := de.Info()
			if err != nil {
				continue
			}
			kind := "-"
			switch {
			case info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0:
				kind = "l"
			case de.IsDir():
				kind = "d"
			}
			fmt.Fprintf(&b, "%s %12d %s %s\n", kind, info.Size(), info.ModTime().UTC().Format("2006-01-02T15:04:05Z"), printable(de.Name()))
		}
		return b.String(), nil
	case protocol.ToolReadFile:
		var a protocol.FileArgs
		if err := decodeArgs(t.Args, &a); err != nil {
			return "", err
		}
		if a.Offset < 0 || a.Length < 0 {
			return "", refused("offset and length must not be negative")
		}
		osp, err := e.winPath(a.Path, false, cert)
		if err != nil {
			return "", err
		}
		f, err := os.Open(osp)
		if err != nil {
			return "", err
		}
		defer f.Close()
		n := int64(protocol.MaxFileBytes)
		if a.Length > 0 && a.Length < n {
			n = a.Length
		}
		head := make([]byte, 2)
		hn, _ := io.ReadFull(f, head)
		if _, err := f.Seek(a.Offset, io.SeekStart); err != nil {
			return "", err
		}
		b, err := io.ReadAll(io.LimitReader(f, n))
		if err != nil {
			return "", err
		}
		if enc := textEncoding(head[:hn], b); enc != "" {
			return decodeUTF16(b, a.Offset, enc) + "\n" + decodedNote(enc), nil
		}
		return string(b), nil
	case protocol.ToolTailFile:
		var a protocol.TailArgs
		if err := decodeArgs(t.Args, &a); err != nil {
			return "", err
		}
		if a.Lines <= 0 || a.Lines > 5000 {
			a.Lines = 200
		}
		osp, err := e.winPath(a.Path, false, cert)
		if err != nil {
			return "", err
		}
		f, err := os.Open(osp)
		if err != nil {
			return "", err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return "", err
		}
		head := make([]byte, 2)
		hn, _ := io.ReadFull(f, head)
		start := fi.Size() - int64(protocol.MaxFileBytes)
		if start < 0 {
			start = 0
		}
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return "", err
		}
		b, err := io.ReadAll(io.LimitReader(f, int64(protocol.MaxFileBytes)))
		if err != nil {
			return "", err
		}
		if enc := textEncoding(head[:hn], b); enc != "" {
			return tailLines(decodeUTF16(b, start, enc), a.Lines) + decodedNote(enc), nil
		}
		lines := bytes.Split(bytes.TrimRight(b, "\r\n"), []byte("\n"))
		if len(lines) > a.Lines {
			lines = lines[len(lines)-a.Lines:]
		}
		return string(bytes.Join(lines, []byte("\n"))) + "\n", nil
	}
	return "", refused("unhandled tool")
}

// tasks reads the tasks through the Task Scheduler, or from the task
// files with run history from its event channel when the Task Scheduler
// refuses the agent's account (it refuses write-restricted tokens).
func (e *WinExecutor) tasks(includeMS bool, off int) string {
	tasks, terr := e.Sys.Tasks()
	var note string
	var h *taskHistory
	if terr != nil {
		note = "# the Task Scheduler refused the agent (" + terr.Error() + "): read from the task files, which hold no next_run"
		tasks, terr = tasksFromFiles(e.Sys, orDefaultStr(e.Sys.Env("windir"), `C:\Windows`)+`\System32\Tasks`), nil
		h = readTaskHistory(e.Sys)
	}
	return formatTasks(tasks, terr, note, includeMS, h, off)
}

// Inventory implements Executor.
func (e *WinExecutor) Inventory(context.Context) (string, string) {
	ov, err := e.Sys.Overview()
	if err != nil {
		ov = "[" + err.Error() + "]"
	}
	socks, err := e.Sys.Sockets()
	if err != nil {
		return ov, "[" + err.Error() + "]"
	}
	ps, _ := e.Sys.Processes()
	return ov, formatSockets(socks, ps, "listen", 0)
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
