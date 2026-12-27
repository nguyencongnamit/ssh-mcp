package agentproto

import (
	"sync"
	"time"
)

// MemoryNonces is a NonceStore in memory, with an optional hook to persist
// it so a restarted agent still refuses a replay.
type MemoryNonces struct {
	mu   sync.Mutex
	seen map[string]time.Time
	// Max bounds the store; when full, Seen refuses (fails closed).
	Max int
	Now func() time.Time
}

// Seen implements NonceStore.
func (m *MemoryNonces) Seen(nonce string, until time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.Now != nil {
		now = m.Now()
	}
	if m.seen == nil {
		m.seen = map[string]time.Time{}
	}
	for n, u := range m.seen {
		if now.After(u) {
			delete(m.seen, n)
		}
	}
	if _, ok := m.seen[nonce]; ok {
		return true, nil
	}
	max := m.Max
	if max == 0 {
		max = 100000
	}
	if len(m.seen) >= max {
		return true, nil // full: refuse rather than forget
	}
	m.seen[nonce] = until
	return false, nil
}

// Snapshot returns the live nonces, for persistence.
func (m *MemoryNonces) Snapshot() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int64, len(m.seen))
	for n, u := range m.seen {
		out[n] = u.Unix()
	}
	return out
}

// Restore loads persisted nonces.
func (m *MemoryNonces) Restore(s map[string]int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[string]time.Time{}
	}
	for n, u := range s {
		if len(n) <= 64 {
			m.seen[n] = time.Unix(u, 0)
		}
	}
}
