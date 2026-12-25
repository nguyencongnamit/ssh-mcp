// Command rootprobe talks to a real root helper the way agent-ro's helper
// does, for the root-helper CI workflow (.github/workflows/root-helper.yml).
// It signs a throwaway certificate with a test CA, sends one request and
// prints the status and body. For evidence streams it checks the framing
// and the SHA-256 trailer, and writes the payload to -out.
//
//	rootprobe -ca /tmp/ca -tool proc_detail -args '{"pid":1}'
//	rootprobe -ca /tmp/ca -tool incident_snapshot -args '{"reason":"CI-1"}' -grant -out /tmp/snap.tgz
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/ca"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
)

func main() {
	caKey := flag.String("ca", "", "test CA private key (OpenSSH)")
	sock := flag.String("socket", protocol.DefaultRootSocket, "root helper socket")
	tool := flag.String("tool", "", "root tool")
	args := flag.String("args", "{}", "JSON arguments")
	grant := flag.Bool("grant", false, "add an incident grant for -tool")
	until := flag.Duration("until", time.Hour, "grant validity (negative = expired)")
	approver := flag.String("approver", "", "grant approver (memory_capture)")
	out := flag.String("out", "", "write an evidence stream here")
	flag.Parse()

	c, err := ca.LoadFile(*caKey)
	check(err)
	c.Paths = `{"allow":["/var/log/"],"deny":[]}`
	ext := map[string]string{}
	if *grant {
		var a struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal([]byte(*args), &a)
		g, _ := json.Marshal(protocol.Grant{Tool: *tool, Reason: a.Reason, Until: time.Now().Add(*until).Unix(), Call: 1, Approver: *approver})
		ext[protocol.IncidentExtension] = string(g)
	}
	e, err := c.IssueLiveExt("rootprobe", "", ext)
	check(err)
	auth := "publickey " + e.Cert.Type() + " " + base64.StdEncoding.EncodeToString(e.Cert.Marshal()) + "\n"

	conn, err := net.Dial("unix", *sock)
	check(err)
	defer conn.Close()
	line, _ := json.Marshal(protocol.RootRequest{Tool: *tool, Args: json.RawMessage(*args), Auth: auth})
	_, err = conn.Write(append(line, '\n'))
	check(err)
	br := bufio.NewReaderSize(conn, 1<<20)
	st, err := protocol.ReadStatus(br)
	check(err)
	fmt.Printf("status ok=%v refused=%v error=%q\n", st.OK, st.Refused, st.Error)
	if !st.OK {
		os.Exit(2)
	}
	if !protocol.IsStreamTool(*tool) {
		_, _ = io.Copy(os.Stdout, br)
		return
	}
	fr := &protocol.FrameReader{R: br}
	h := sha256.New()
	var w io.Writer = h
	if *out != "" {
		f, err := os.Create(*out)
		check(err)
		defer f.Close()
		w = io.MultiWriter(h, f)
	}
	n, err := io.Copy(w, fr)
	check(err)
	sum := hex.EncodeToString(h.Sum(nil))
	fmt.Printf("stream bytes=%d sha256=%s trailer=%+v\n", n, sum, *fr.Trailer)
	if fr.Trailer.SHA256 != sum || fr.Trailer.Bytes != n || fr.Trailer.Error != "" {
		fmt.Println("TRAILER MISMATCH")
		os.Exit(1)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "rootprobe:", err)
		os.Exit(1)
	}
}
