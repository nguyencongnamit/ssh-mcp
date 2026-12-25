package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Approval is a request for a second person to allow one memory_capture:
// bound to one tool, host, requester and reason, single use, short-lived.
type Approval struct {
	ID        int64
	Tool      string
	Host      string
	Requester string
	Reason    string
	Created   time.Time
	Expires   time.Time
	// State is pending, approved, rejected or used.
	State    string
	Approver string
	Decided  time.Time
}

// ApprovalTTL is how long a request stays open, and how long an approval
// stays usable once given.
const ApprovalTTL = 30 * time.Minute

// Approval errors.
var (
	ErrApprovalNotFound = errors.New("no such approval request")
	ErrSelfApproval     = errors.New("the requester cannot approve their own request")
	ErrApprovalClosed   = errors.New("approval request is no longer pending")
)

const approvalCols = `id, tool, host, requester, reason, created, expires, state, approver, decided`

func scanApproval(sc interface{ Scan(...any) error }) (Approval, error) {
	var a Approval
	var created, expires, decided string
	if err := sc.Scan(&a.ID, &a.Tool, &a.Host, &a.Requester, &a.Reason, &created, &expires, &a.State, &a.Approver, &decided); err != nil {
		return a, err
	}
	a.Created, _ = time.Parse(time.RFC3339Nano, created)
	a.Expires, _ = time.Parse(time.RFC3339Nano, expires)
	if decided != "" {
		a.Decided, _ = time.Parse(time.RFC3339Nano, decided)
	}
	return a, nil
}

func (s *Store) clock() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// RequestApproval returns the open request for (tool, host, requester,
// reason), creating one if there is none. An approved, unused, unexpired
// request is returned as is, so the caller can consume it.
func (s *Store) RequestApproval(ctx context.Context, tool, host, requester, reason string) (Approval, bool, error) {
	now := s.clock()
	row := s.db.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals
		WHERE tool = ? AND host = ? AND requester = ? AND reason = ? AND state IN ('pending', 'approved') AND expires > ?
		ORDER BY id DESC LIMIT 1`, tool, host, requester, reason, now.Format(time.RFC3339Nano))
	a, err := scanApproval(row)
	if err == nil {
		return a, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return a, false, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO approvals (tool, host, requester, reason, created, expires, state) VALUES (?, ?, ?, ?, ?, ?, 'pending')`,
		tool, host, requester, reason, now.Format(time.RFC3339Nano), now.Add(ApprovalTTL).Format(time.RFC3339Nano))
	if err != nil {
		return a, false, err
	}
	id, _ := res.LastInsertId()
	a, err = s.GetApproval(ctx, id)
	return a, true, err
}

// GetApproval returns one request.
func (s *Store) GetApproval(ctx context.Context, id int64) (Approval, error) {
	a, err := scanApproval(s.db.QueryRowContext(ctx, `SELECT `+approvalCols+` FROM approvals WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrApprovalNotFound
	}
	return a, err
}

// ListApprovals returns the most recent requests, newest first.
func (s *Store) ListApprovals(ctx context.Context, n int) ([]Approval, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+approvalCols+` FROM approvals ORDER BY id DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DecideApproval approves or rejects a pending, unexpired request. The
// approver must differ from the requester. An approval is usable for
// ApprovalTTL from now.
func (s *Store) DecideApproval(ctx context.Context, id int64, approver string, approve bool) (Approval, error) {
	a, err := s.GetApproval(ctx, id)
	if err != nil {
		return a, err
	}
	now := s.clock()
	switch {
	case approver == "" || approver == a.Requester:
		return a, ErrSelfApproval
	case a.State != "pending" || !now.Before(a.Expires):
		return a, ErrApprovalClosed
	}
	state := "rejected"
	if approve {
		state = "approved"
	}
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET state = ?, approver = ?, decided = ?, expires = ?
		WHERE id = ? AND state = 'pending'`, state, approver, now.Format(time.RFC3339Nano), now.Add(ApprovalTTL).Format(time.RFC3339Nano), id)
	if err != nil {
		return a, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return a, ErrApprovalClosed
	}
	return s.GetApproval(ctx, id)
}

// ConsumeApproval marks an approved, unexpired request used, once. It fails
// if another call used it first.
func (s *Store) ConsumeApproval(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET state = 'used' WHERE id = ? AND state = 'approved' AND expires > ?`,
		id, s.clock().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("approval #%d is not usable (used, rejected or expired)", id)
	}
	return nil
}
