package store

import (
	"context"
	"testing"
)

// An account is not verified until its owner proved they read the mailbox; the proof is kept.
func TestEmailVerifiedIsSetOnlyByMarking(t *testing.T) {
	s := testPostgres(t)
	ctx := context.Background()
	u := newTestUser(t, s)
	got, err := s.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.EmailVerified {
		t.Fatal("a new account is verified")
	}
	// setting a password (by the user or by an administrator) is not a proof of the mailbox
	if err := s.SetUserPassword(ctx, u.ID, "hash"); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.UserByID(ctx, u.ID); got.EmailVerified {
		t.Fatal("SetUserPassword verified the e-mail")
	}
	if err := s.MarkEmailVerified(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = s.UserByID(ctx, u.ID)
	if !got.EmailVerified {
		t.Fatal("not verified after MarkEmailVerified")
	}
	// idempotent: the first proof stays
	var first, second any
	_ = s.pool.QueryRow(ctx, `SELECT email_verified_at FROM identity_users WHERE id = $1`, u.ID).Scan(&first)
	if err := s.MarkEmailVerified(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	_ = s.pool.QueryRow(ctx, `SELECT email_verified_at FROM identity_users WHERE id = $1`, u.ID).Scan(&second)
	if first != second {
		t.Errorf("the proof moved: %v -> %v", first, second)
	}
}
