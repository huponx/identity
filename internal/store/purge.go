package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The delete of an account is soft (DeleteUser sets deleted_at). Every service that keeps data per user purges its own
// data and says so with MarkUserPurged (a row of identity_user_purge_marks, one per service); FinishUserDelete then
// deletes the row of the user once every required service marked it and the grace period has passed.

// DeletedUser is a deleted account.
type DeletedUser struct {
	ID        string
	DeletedAt time.Time
}

// UsersByIDs returns the users with the given ids, deleted ones included (Deleted is set for them). Unknown and
// malformed ids are left out.
func (s *Store) UsersByIDs(ctx context.Context, ids []string) ([]*User, []bool, error) {
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, err := uuid.Parse(id); err == nil {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return nil, nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT `+userCols+`, deleted_at IS NOT NULL FROM identity_users WHERE id::text = ANY ($1)`, valid)
	if err != nil {
		return nil, nil, mapErr(err)
	}
	defer rows.Close()
	var users []*User
	var deleted []bool
	for rows.Next() {
		var u User
		var d bool
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.Locale, &u.PasswordHash, &u.PasswordChangedAt, &u.Disabled, &u.MFAEnabled, &u.MFAEnforced, &u.MustChangePassword, &u.CreatedAt, &u.HasAvatar, &u.LastLoginAt, &u.Theme, &u.PendingApproval, &u.EmailVerified, &d); err != nil {
			return nil, nil, mapErr(err)
		}
		users = append(users, &u)
		deleted = append(deleted, d)
	}
	return users, deleted, mapErr(rows.Err())
}

// ListDeletedUsers returns up to limit deleted users after the id `after` (ordered by id) that the service has not
// marked purged.
func (s *Store) ListDeletedUsers(ctx context.Context, service, after string, limit int) ([]DeletedUser, error) {
	rows, err := s.pool.Query(ctx, `SELECT u.id::text, u.deleted_at FROM identity_users u
		WHERE u.deleted_at IS NOT NULL AND u.id::text > $2
		AND NOT EXISTS (SELECT 1 FROM identity_user_purge_marks m WHERE m.user_id = u.id AND m.service = $1)
		ORDER BY u.id::text LIMIT $3`, service, after, limit)
	if err != nil {
		return nil, mapErr(err)
	}
	us, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (DeletedUser, error) {
		var u DeletedUser
		return u, r.Scan(&u.ID, &u.DeletedAt)
	})
	return us, mapErr(err)
}

// MarkUserPurged sets (purged) or clears the mark of the service for a deleted user; ErrNotFound for a user that is
// not deleted.
func (s *Store) MarkUserPurged(ctx context.Context, userID, service string, purged bool) error {
	if _, err := uuid.Parse(userID); err != nil {
		return ErrNotFound
	}
	if !purged {
		_, err := s.pool.Exec(ctx, `DELETE FROM identity_user_purge_marks WHERE user_id = $1 AND service = $2`, userID, service)
		return mapErr(err)
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO identity_user_purge_marks (user_id, service)
		SELECT id, $2 FROM identity_users WHERE id = $1 AND deleted_at IS NOT NULL ON CONFLICT DO NOTHING`, userID, service)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		var ok bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM identity_users WHERE id = $1 AND deleted_at IS NOT NULL)`, userID).Scan(&ok); err != nil {
			return mapErr(err)
		}
		if !ok {
			return ErrNotFound
		}
	}
	return nil
}

// FinishUserDelete deletes the row of a deleted user when every service in required marked its data purged and the
// grace period (counted from deleted_at) has passed. It reports whether the row was deleted.
func (s *Store) FinishUserDelete(ctx context.Context, userID string, grace time.Duration, required []string) (bool, error) {
	if _, err := uuid.Parse(userID); err != nil {
		return false, ErrNotFound
	}
	if required == nil {
		required = []string{}
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM identity_users u WHERE u.id = $1 AND u.deleted_at IS NOT NULL
		AND u.deleted_at < now() - make_interval(secs => $2)
		AND NOT EXISTS (SELECT 1 FROM unnest($3::text[]) AS r(service)
			WHERE NOT EXISTS (SELECT 1 FROM identity_user_purge_marks m WHERE m.user_id = u.id AND m.service = r.service))`,
		userID, grace.Seconds(), required)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() > 0, nil
}

// FinishDeletedUsers deletes up to limit rows of deleted users that every service in required marked purged and
// whose grace period has passed (FinishUserDelete for many users, run by identity itself on a timer: the services
// stop seeing a user once they marked it, so none of them can be the one to finish). It returns how many it deleted.
func (s *Store) FinishDeletedUsers(ctx context.Context, grace time.Duration, required []string, limit int) (int64, error) {
	if required == nil {
		required = []string{}
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM identity_users WHERE id IN (
		SELECT u.id FROM identity_users u WHERE u.deleted_at IS NOT NULL AND u.deleted_at < now() - make_interval(secs => $1)
		AND NOT EXISTS (SELECT 1 FROM unnest($2::text[]) AS r(service)
			WHERE NOT EXISTS (SELECT 1 FROM identity_user_purge_marks m WHERE m.user_id = u.id AND m.service = r.service))
		ORDER BY u.deleted_at LIMIT $3)`, grace.Seconds(), required, limit)
	if err != nil {
		return 0, mapErr(err)
	}
	return tag.RowsAffected(), nil
}
