//go:build linux

package rootreport

import "os/exec"

type execCmd struct {
	bin  string
	args []string
}

func (e *execCmd) run() (string, error) {
	b, err := exec.Command(e.bin, e.args...).CombinedOutput()
	return string(b), err
}
