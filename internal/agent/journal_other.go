//go:build !linux

package agent

const noFollow = 0

// NewJournal is Linux-only for now.
func NewJournal(*Config) (*Journal, error) { return nil, errNoJournal }
