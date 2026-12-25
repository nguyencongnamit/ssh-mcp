package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestApprovals(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	ctx := context.Background()

	a, created, err := st.RequestApproval(ctx, "memory_capture", "web-1", "bot:ir", "INC-0042 dump")
	if err != nil || !created || a.State != "pending" {
		t.Fatalf("%+v %v %v", a, created, err)
	}
	// Asking again returns the same request.
	b, created, _ := st.RequestApproval(ctx, "memory_capture", "web-1", "bot:ir", "INC-0042 dump")
	if created || b.ID != a.ID {
		t.Fatal("duplicate request")
	}
	// A different reason or host is a different request.
	c, created, _ := st.RequestApproval(ctx, "memory_capture", "web-1", "bot:ir", "INC-0042 again")
	if !created || c.ID == a.ID {
		t.Fatal("reason not bound")
	}
	if st.ConsumeApproval(ctx, a.ID) == nil {
		t.Fatal("pending request consumed")
	}
	if _, err := st.DecideApproval(ctx, a.ID, "bot:ir", true); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err := st.DecideApproval(ctx, a.ID, "", true); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("empty approver: %v", err)
	}
	if a, err = st.DecideApproval(ctx, a.ID, "console:alice", true); err != nil || a.State != "approved" || a.Approver != "console:alice" {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := st.DecideApproval(ctx, a.ID, "console:alice", false); !errors.Is(err, ErrApprovalClosed) {
		t.Fatal("decided twice")
	}
	// Single use, even under concurrent calls.
	var wg sync.WaitGroup
	ok := 0
	var mu sync.Mutex
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st.ConsumeApproval(ctx, a.ID) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("approval used %d times", ok)
	}
	// Expiry: an approval not used in time is gone; a request not decided in time cannot be approved.
	d, _, _ := st.RequestApproval(ctx, "memory_capture", "web-1", "bot:ir", "INC-0042 late")
	_, _ = st.DecideApproval(ctx, d.ID, "console:alice", true)
	now = now.Add(ApprovalTTL + time.Minute)
	if st.ConsumeApproval(ctx, d.ID) == nil {
		t.Fatal("expired approval used")
	}
	if _, err := st.DecideApproval(ctx, c.ID, "console:alice", true); !errors.Is(err, ErrApprovalClosed) {
		t.Fatal("expired request approved")
	}
	// Rejected requests are closed; asking again opens a new one.
	e, _, _ := st.RequestApproval(ctx, "memory_capture", "web-1", "bot:ir", "INC-0042 reject")
	if e, _ = st.DecideApproval(ctx, e.ID, "console:alice", false); e.State != "rejected" || st.ConsumeApproval(ctx, e.ID) == nil {
		t.Fatal("rejected request usable")
	}
	f, created, _ := st.RequestApproval(ctx, "memory_capture", "web-1", "bot:ir", "INC-0042 reject")
	if !created || f.ID == e.ID {
		t.Fatal("rejected request reopened")
	}
	list, _ := st.ListApprovals(ctx, 10)
	if len(list) != 5 || list[0].ID != f.ID {
		t.Fatalf("list %+v", list)
	}
}
