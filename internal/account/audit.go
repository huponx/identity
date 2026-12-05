package account

import (
	"context"

	"github.com/huponx/gocommon/auditclient"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
)

// The sign in flows are HTTP, not gRPC calls, so the audit interceptor does not see them: the account service records
// them itself. Nothing here fails or slows a login (Emit queues the event). The address of the person is the one
// the caller passes in (the client IP of the request); no e-mail address, password or code is ever recorded.

func (s *Service) emit(ctx context.Context, e auditclient.Event) {
	if s.Audit != nil {
		s.Audit.Emit(ctx, e)
	}
}

// auditLogin records a sign in (method password or passkey) that worked.
func (s *Service) auditLogin(ctx context.Context, userID, method, ip string) {
	s.emit(ctx, auditclient.Event{Category: "auth", Action: "auth.login", Severity: auditv1.Severity_SEVERITY_INFO,
		Visibility: auditv1.Visibility_VISIBILITY_SELF, Result: auditv1.Result_RESULT_SUCCESS, ActorID: userID, IP: ip,
		TargetType: "user", TargetID: userID, Metadata: map[string]any{"method": method}})
}

// auditLoginFailed records a refused sign in. userID is empty when the address is not an account.
func (s *Service) auditLoginFailed(ctx context.Context, userID, method, reason, ip string) {
	vis := auditv1.Visibility_VISIBILITY_INTERNAL
	if userID != "" {
		vis = auditv1.Visibility_VISIBILITY_SELF // the owner sees someone failing to enter their account
	}
	s.emit(ctx, auditclient.Event{Category: "auth", Action: "auth.login_failed", Severity: auditv1.Severity_SEVERITY_WARN,
		Visibility: vis, Result: auditv1.Result_RESULT_DENIED, ActorID: userID, IP: ip,
		TargetType: "user", TargetID: userID, Metadata: map[string]any{"method": method, "reason": reason}})
}

// auditMFA records the check of the second factor.
func (s *Service) auditMFA(ctx context.Context, userID string, err error, recovery bool) {
	e := auditclient.Event{Category: "auth", Action: "auth.mfa_verified", Severity: auditv1.Severity_SEVERITY_INFO,
		Visibility: auditv1.Visibility_VISIBILITY_SELF, Result: auditv1.Result_RESULT_SUCCESS, ActorID: userID,
		TargetType: "user", TargetID: userID}
	if recovery {
		e.Severity = auditv1.Severity_SEVERITY_WARN // a recovery code is spent
		e.Metadata = map[string]any{"recovery_code": true}
	}
	if err != nil {
		e.Action, e.Severity, e.Result = "auth.mfa_failed", auditv1.Severity_SEVERITY_WARN, auditv1.Result_RESULT_DENIED
	}
	s.emit(ctx, e)
}

// auditReset records a password set through the link of the reset mail.
func (s *Service) auditReset(ctx context.Context, userID string) {
	s.emit(ctx, auditclient.Event{Category: "auth", Action: "auth.password_reset_completed", Severity: auditv1.Severity_SEVERITY_CRITICAL,
		Visibility: auditv1.Visibility_VISIBILITY_SELF, Result: auditv1.Result_RESULT_SUCCESS, ActorID: userID,
		TargetType: "user", TargetID: userID})
}

// auditRegistered records the request of an account by a visitor.
func (s *Service) auditRegistered(ctx context.Context, userID string, pending bool, ip string) {
	s.emit(ctx, auditclient.Event{Category: "user", Action: "user.registered", Severity: auditv1.Severity_SEVERITY_INFO,
		Visibility: auditv1.Visibility_VISIBILITY_INTERNAL, Result: auditv1.Result_RESULT_SUCCESS, ActorID: userID, IP: ip,
		TargetType: "user", TargetID: userID, Metadata: map[string]any{"pending_approval": pending}})
}
