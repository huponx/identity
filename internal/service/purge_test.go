package service

import (
	"context"
	"strconv"
	"testing"

	identityv1 "github.com/huponx/protogen/go/identity/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPurgeRPCsValidate(t *testing.T) {
	s := &Service{} // the checks come before the store
	ctx := context.Background()
	ids := make([]string, maxGetUsers+1)
	for i := range ids {
		ids[i] = strconv.Itoa(i)
	}
	if _, err := s.GetUsers(ctx, &identityv1.GetUsersRequest{Ids: ids}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("too many ids: %v", err)
	}
	if _, err := s.ListDeletedUsers(ctx, &identityv1.ListDeletedUsersRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("list without service: %v", err)
	}
	if _, err := s.MarkUserPurged(ctx, &identityv1.MarkUserPurgedRequest{UserId: "x"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("mark without service: %v", err)
	}
}
