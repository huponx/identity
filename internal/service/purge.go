package service

import (
	"context"
	"strings"

	"github.com/huponx/gocommon/apperror"
	identityv1 "github.com/huponx/protogen/go/identity/v1"
)

const (
	maxGetUsers        = 200
	defaultDeletedPage = 100
	maxDeletedPage     = 500
)

// GetUsers returns the users with the given ids in one call; deleted users come with deleted = true.
func (s *Service) GetUsers(ctx context.Context, req *identityv1.GetUsersRequest) (*identityv1.GetUsersResponse, error) {
	if len(req.GetIds()) > maxGetUsers {
		return nil, apperror.InvalidArgument("at most 200 ids").WithReason("too_many_ids")
	}
	users, deleted, err := s.Store.UsersByIDs(ctx, req.GetIds())
	if err != nil {
		return nil, toErr(err)
	}
	out := &identityv1.GetUsersResponse{}
	for i, u := range users {
		m := toUser(u, nil)
		m.Deleted = deleted[i]
		out.Users = append(out.Users, m)
	}
	return out, nil
}

func requireService(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", apperror.InvalidArgument("service is required").WithReason("service_required")
	}
	return name, nil
}

// ListDeletedUsers is the work list of a service that purges its data of deleted accounts.
func (s *Service) ListDeletedUsers(ctx context.Context, req *identityv1.ListDeletedUsersRequest) (*identityv1.ListDeletedUsersResponse, error) {
	svc, err := requireService(req.GetService())
	if err != nil {
		return nil, err
	}
	limit := int(req.GetLimit())
	if limit <= 0 {
		limit = defaultDeletedPage
	}
	limit = min(limit, maxDeletedPage)
	list, err := s.Store.ListDeletedUsers(ctx, svc, req.GetAfter(), limit)
	if err != nil {
		return nil, toErr(err)
	}
	out := &identityv1.ListDeletedUsersResponse{}
	for _, u := range list {
		out.Users = append(out.Users, &identityv1.DeletedUser{UserId: u.ID, DeletedAt: u.DeletedAt.Unix()})
	}
	return out, nil
}

// MarkUserPurged records that a service holds nothing of a deleted user (or, with purged = false, that it does again).
func (s *Service) MarkUserPurged(ctx context.Context, req *identityv1.MarkUserPurgedRequest) (*identityv1.MarkUserPurgedResponse, error) {
	svc, err := requireService(req.GetService())
	if err != nil {
		return nil, err
	}
	if err := s.Store.MarkUserPurged(ctx, req.GetUserId(), svc, req.GetPurged()); err != nil {
		return nil, toErr(err)
	}
	return &identityv1.MarkUserPurgedResponse{}, nil
}

// FinishUserDelete deletes the row of a deleted user when every service in PurgeServices marked its data purged and
// PurgeGrace has passed since the delete.
func (s *Service) FinishUserDelete(ctx context.Context, req *identityv1.FinishUserDeleteRequest) (*identityv1.FinishUserDeleteResponse, error) {
	ok, err := s.Store.FinishUserDelete(ctx, req.GetUserId(), s.PurgeGrace, s.PurgeServices)
	if err != nil {
		return nil, toErr(err)
	}
	return &identityv1.FinishUserDeleteResponse{Deleted: ok}, nil
}
