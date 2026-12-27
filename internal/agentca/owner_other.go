//go:build !unix

package agentca

import "os"

func checkOwner(os.FileInfo, string) error { return nil }
