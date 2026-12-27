//go:build unix

package helper

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

// The macOS agent runs the helper's own code with these fixed commands
// (root-owned, from the trusted directories, empty environment).
var darwinOverview = []section{
	{"sw_vers", "sw_vers", nil},
	{"uname", "uname", []string{"-a"}},
	{"uptime", "uptime", nil},
	{"memory", "sysctl", []string{"hw.memsize", "vm.swapusage"}},
	{"vm_stat", "vm_stat", nil},
	{"disk", "df", []string{"-h"}},
	{"cpus", "sysctl", []string{"-n", "hw.ncpu"}},
}

// darwinListening lists listening TCP and unbound UDP sockets with their
// process, from netstat -anv (which names the process for every socket,
// without root). macOS has no ss.
func (h *Helper) darwinListening(ctx context.Context, w io.Writer) error {
	fmt.Fprintln(w, "proto\tlocal\tforeign\tstate\tprocess\tpid")
	for _, p := range []string{"tcp", "udp"} {
		cmd, err := h.command(ctx, "netstat", "-anv", "-p", p)
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		cmd.Stdout = newCapWriter(&buf, protocol.MaxFileBytes)
		cmd.Stderr = cmd.Stdout
		runErr := cmd.Run()
		for _, r := range parseNetstatV(&buf, p == "tcp") {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", r.proto, r.local, r.foreign, r.state, r.process, r.pid)
		}
		if err := reportExit(ctx, w, runErr); err != nil {
			return err
		}
	}
	return nil
}

type netRow struct{ proto, local, foreign, state, process, pid string }

// parseNetstatV keeps the listening rows of `netstat -anv -p tcp|udp`:
// TCP in LISTEN, UDP with no foreign address. The columns are proto,
// recv-q, send-q, local, foreign, [state,] rxbytes, txbytes, rhiwat,
// shiwat, process:pid, then eight fixed fields; the process name may hold
// spaces.
func parseNetstatV(r io.Reader, tcp bool) []netRow {
	var out []netRow
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || !(strings.HasPrefix(f[0], "tcp") || strings.HasPrefix(f[0], "udp")) {
			continue
		}
		row := netRow{proto: f[0], local: f[3], foreign: f[4]}
		first := 9 // first field of process:pid
		if tcp {
			row.state = f[5]
			first = 10
			if row.state != "LISTEN" {
				continue
			}
		} else if row.foreign != "*.*" {
			continue
		}
		if len(f) >= first+1+8 {
			proc := strings.Join(f[first:len(f)-8], " ")
			if i := strings.LastIndexByte(proc, ':'); i > 0 {
				row.process, row.pid = proc[:i], proc[i+1:]
			} else {
				row.process = proc
			}
		}
		out = append(out, row)
	}
	return out
}
