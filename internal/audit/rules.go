// Package audit says which calls of the identity API are audit events: user lifecycle, the security of an account
// (password, second factor, passkeys, sessions) and who may do what (roles, clients, exchange policies). The sign in
// flows that are not gRPC calls (password and passkey login, reset links, registration) are recorded by the account
// service through the same client (see Events).
package audit

import (
	"github.com/huponx/gocommon/auditclient"
	auditv1 "github.com/huponx/protogen/go/audit/v1"
)

const (
	info     = auditv1.Severity_SEVERITY_INFO
	warn     = auditv1.Severity_SEVERITY_WARN
	critical = auditv1.Severity_SEVERITY_CRITICAL

	vInternal  = auditv1.Visibility_VISIBILITY_INTERNAL
	vWorkspace = auditv1.Visibility_VISIBILITY_WORKSPACE
	vSelf      = auditv1.Visibility_VISIBILITY_SELF

	svc = "/identity.v1.IdentityService/"
)

// Rules are the audited calls (see the package comment).
var Rules = auditclient.Rules{
	svc + "CreateUser": {Category: "user", Action: "user.created", Severity: warn, Visibility: vInternal,
		Target: auditclient.TargetOf("user", "resp.user.id")},
	svc + "UpdateUser": {Category: "user", Action: "user.updated", Severity: info, Visibility: vInternal,
		Target: auditclient.TargetOf("user", "user_id")},
	svc + "SetUserDisabled": {Category: "user", Action: "user.disabled_changed", Severity: critical, Visibility: vInternal,
		Target:   auditclient.TargetOf("user", "user_id"),
		Metadata: auditclient.MetaOf("disabled", "disabled")},
	svc + "DeleteUser": {Category: "user", Action: "user.deleted", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("user", "user_id")},
	svc + "ApproveUser": {Category: "user", Action: "user.approved", Severity: warn, Visibility: vInternal,
		Target: auditclient.TargetOf("user", "user_id")},
	svc + "RejectUser": {Category: "user", Action: "user.rejected", Severity: warn, Visibility: vInternal,
		Target: auditclient.TargetOf("user", "user_id")},
	svc + "SetUserPassword": {Category: "auth", Action: "auth.password_set_by_admin", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("user", "user_id")},
	svc + "SendPasswordReset": {Category: "auth", Action: "auth.password_reset_sent", Severity: info, Visibility: vInternal,
		Target: auditclient.TargetOf("user", "user_id")},
	svc + "RevokeUserSessions": {Category: "auth", Action: "auth.sessions_revoked", Severity: warn, Visibility: vInternal,
		Target:   auditclient.TargetOf("user", "user_id"),
		Metadata: auditclient.MetaOf("revoked", "resp.revoked")},
	svc + "RevokeToken": {Category: "auth", Action: "auth.token_revoked", Severity: warn, Visibility: vInternal,
		Target: auditclient.TargetOf("token", "jti")},
	svc + "SetUserMFA": {Category: "auth", Action: "auth.mfa_set_by_admin", Severity: critical, Visibility: vInternal,
		Target:   auditclient.TargetOf("user", "user_id"),
		Metadata: auditclient.MetaOf("enabled", "enabled")},
	svc + "EnforceUserMFA": {Category: "auth", Action: "auth.mfa_enforced_by_admin", Severity: warn, Visibility: vInternal,
		Target:   auditclient.TargetOf("user", "user_id"),
		Metadata: auditclient.MetaOf("enforced", "enforced")},
	svc + "ResetUserMFA": {Category: "auth", Action: "auth.mfa_reset_by_admin", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("user", "user_id")},
	svc + "ChangeMyPassword":          {Category: "auth", Action: "auth.password_changed", Severity: warn, Visibility: vSelf},
	svc + "ConfirmMyMFA":              {Category: "auth", Action: "auth.mfa_enabled", Severity: warn, Visibility: vSelf, SuccessOnly: true},
	svc + "DisableMyMFA":              {Category: "auth", Action: "auth.mfa_disabled", Severity: critical, Visibility: vSelf},
	svc + "RegenerateMyRecoveryCodes": {Category: "auth", Action: "auth.recovery_codes_regenerated", Severity: warn, Visibility: vSelf, SuccessOnly: true},
	svc + "FinishMyPasskey": {Category: "auth", Action: "auth.passkey_added", Severity: warn, Visibility: vSelf,
		Target: auditclient.TargetOf("passkey", "resp.passkey.id"), SuccessOnly: true},
	svc + "DeleteMyPasskey": {Category: "auth", Action: "auth.passkey_deleted", Severity: warn, Visibility: vSelf,
		Target: auditclient.TargetOf("passkey", "id")},
	svc + "RevokeMySession": {Category: "auth", Action: "auth.session_revoked", Severity: info, Visibility: vSelf,
		Target: auditclient.TargetOf("session", "id"), SuccessOnly: true},
	svc + "RevokeMyOtherSessions": {Category: "auth", Action: "auth.other_sessions_revoked", Severity: warn, Visibility: vSelf,
		Metadata: auditclient.MetaOf("revoked", "resp.revoked"), SuccessOnly: true},
	svc + "CreateRole": {Category: "access", Action: "access.role_created", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("role", "role.name")},
	svc + "SetRolePermissions": {Category: "access", Action: "access.role_permissions_changed", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("role", "role")},
	svc + "UpdateRole": {Category: "access", Action: "access.role_updated", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("role", "role")},
	svc + "DeleteRole": {Category: "access", Action: "access.role_deleted", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("role", "role")},
	svc + "AssignRole": {Category: "access", Action: "access.role_assigned", Severity: critical, Visibility: vInternal,
		Target:   auditclient.TargetOf("user", "user_id"),
		Metadata: auditclient.MetaOf("role", "role", "client_id", "client_id")},
	svc + "RevokeRole": {Category: "access", Action: "access.role_revoked", Severity: critical, Visibility: vInternal,
		Target:   auditclient.TargetOf("user", "user_id"),
		Metadata: auditclient.MetaOf("role", "role", "client_id", "client_id")},
	svc + "CreateClient": {Category: "access", Action: "access.client_created", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("client", "resp.client.client_id")},
	svc + "UpdateClient": {Category: "access", Action: "access.client_updated", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("client", "client_id")},
	svc + "SetClientDisabled": {Category: "access", Action: "access.client_disabled_changed", Severity: critical, Visibility: vInternal,
		Target:   auditclient.TargetOf("client", "client_id"),
		Metadata: auditclient.MetaOf("disabled", "disabled")},
	svc + "DeleteClient": {Category: "access", Action: "access.client_deleted", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("client", "client_id")},
	svc + "RotateClientSecret": {Category: "access", Action: "access.client_secret_rotated", Severity: critical, Visibility: vInternal,
		Target: auditclient.TargetOf("client", "client_id")},
	svc + "SetExchangePolicy": {Category: "access", Action: "access.exchange_policy_changed", Severity: critical, Visibility: vInternal,
		Metadata: auditclient.MetaOf("delete", "delete")},
	svc + "SetRegistrationSettings": {Category: "access", Action: "access.registration_settings_changed", Severity: critical, Visibility: vInternal,
		Metadata: auditclient.MetaOf("requires_approval", "requires_approval")},
}
