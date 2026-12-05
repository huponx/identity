package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPurgeFlow(t *testing.T) {
	ctx := context.Background()
	s := testPostgres(t)
	u := newTestUser(t, s)
	live := newTestUser(t, s)

	// users by ids: live ones as they are, unknown and malformed ids left out
	us, deleted, err := s.UsersByIDs(ctx, []string{u.ID, live.ID, "00000000-0000-0000-0000-000000000000", "not-a-uuid"})
	if err != nil || len(us) != 2 || deleted[0] || deleted[1] {
		t.Fatalf("UsersByIDs: %v %v %v", us, deleted, err)
	}

	// nothing to purge before the delete, and a live user cannot be marked
	if err := s.MarkUserPurged(ctx, u.ID, "dictionary", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mark of a live user: %v", err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}

	us, deleted, err = s.UsersByIDs(ctx, []string{u.ID})
	if err != nil || len(us) != 1 || !deleted[0] {
		t.Fatalf("deleted user: %v %v %v", us, deleted, err)
	}
	list, err := s.ListDeletedUsers(ctx, "dictionary", "", 500)
	if err != nil || !hasDeleted(list, u.ID) {
		t.Fatalf("ListDeletedUsers: %v %v", list, err)
	}
	if hasDeleted(list, live.ID) {
		t.Fatal("a live user is listed as deleted")
	}

	// the mark is per service
	if err := s.MarkUserPurged(ctx, u.ID, "dictionary", true); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkUserPurged(ctx, u.ID, "dictionary", true); err != nil {
		t.Fatalf("a second mark is a no-op: %v", err)
	}
	if list, _ = s.ListDeletedUsers(ctx, "dictionary", "", 500); hasDeleted(list, u.ID) {
		t.Fatal("a marked user is listed again")
	}
	if list, _ = s.ListDeletedUsers(ctx, "workspace", "", 500); !hasDeleted(list, u.ID) {
		t.Fatal("the other service must still see the user")
	}

	// the row goes only when every required service marked it and the grace period has passed
	if ok, err := s.FinishUserDelete(ctx, u.ID, 0, []string{"dictionary", "workspace"}); err != nil || ok {
		t.Fatalf("finish before workspace marked: %v %v", ok, err)
	}
	if ok, err := s.FinishUserDelete(ctx, u.ID, time.Hour, []string{"dictionary"}); err != nil || ok {
		t.Fatalf("finish inside the grace period: %v %v", ok, err)
	}
	// a mark can be taken back (rows were written after the purge)
	if err := s.MarkUserPurged(ctx, u.ID, "dictionary", false); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.FinishUserDelete(ctx, u.ID, 0, []string{"dictionary"}); err != nil || ok {
		t.Fatalf("finish after the mark was cleared: %v %v", ok, err)
	}
	if err := s.MarkUserPurged(ctx, u.ID, "dictionary", true); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.FinishUserDelete(ctx, u.ID, 0, []string{"dictionary"}); err != nil || !ok {
		t.Fatalf("finish: %v %v", ok, err)
	}
	if us, _, _ := s.UsersByIDs(ctx, []string{u.ID}); len(us) != 0 {
		t.Fatal("the row of the user is still there")
	}
	// the bulk version, for the timer of identity
	w := newTestUser(t, s)
	if err := s.DeleteUser(ctx, w.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := s.FinishDeletedUsers(ctx, 0, []string{"dictionary"}, 100); err != nil || hasUser(t, s, w.ID) == false {
		t.Fatalf("bulk finish without a mark: %d %v", n, err)
	}
	if err := s.MarkUserPurged(ctx, w.ID, "dictionary", true); err != nil {
		t.Fatal(err)
	}
	if n, err := s.FinishDeletedUsers(ctx, 0, []string{"dictionary"}, 100); err != nil || n < 1 || hasUser(t, s, w.ID) {
		t.Fatalf("bulk finish: %d %v", n, err)
	}
	// never a live user
	if ok, err := s.FinishUserDelete(ctx, live.ID, 0, nil); err != nil || ok {
		t.Fatalf("finish of a live user: %v %v", ok, err)
	}
}

func hasDeleted(list []DeletedUser, id string) bool {
	for _, u := range list {
		if u.ID == id {
			return true
		}
	}
	return false
}

func hasUser(t *testing.T, s *Store, id string) bool {
	t.Helper()
	us, _, err := s.UsersByIDs(context.Background(), []string{id})
	if err != nil {
		t.Fatal(err)
	}
	return len(us) == 1
}
