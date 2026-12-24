package evtxq

import (
	"bytes"
	"math/rand"
	"testing"
	"time"
)

func TestMutationTiming(t *testing.T) {
	b := sample(t, "Security_1_record.evtx")
	rng := rand.New(rand.NewSource(1))
	var worst time.Duration
	for i := 0; i < 300; i++ {
		c := append([]byte(nil), b...)
		for j := 0; j < 8; j++ {
			c[rng.Intn(len(c))] = byte(rng.Intn(256))
		}
		start := time.Now()
		_, _ = Scan(bytes.NewReader(c), "f", Filter{Limit: 50}, func(Event) error { return nil })
		if d := time.Since(start); d > worst {
			worst = d
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("mutation %d took %v", i, time.Since(start))
		}
	}
	t.Logf("worst %v", worst)
}
