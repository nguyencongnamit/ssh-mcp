// Command gendocs writes the Windows SSM documents on any OS (the ssh-mcp
// server itself builds only for Linux and macOS). Used by the Windows CI job.
//
//	go run ./testbed/windows/gendocs -out DIR
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/nguyencongnamit/ssh-mcp/internal/winssm"
)

func main() {
	out := flag.String("out", "", "directory")
	prefix := flag.String("prefix", winssm.DefaultPrefix, "document name prefix")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "-out is required")
		os.Exit(2)
	}
	sums, err := winssm.WriteDocuments(*out, *prefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(sums)
}
