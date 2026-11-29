// Package metrics counts what identity does for its users (sign ins, tokens, registrations). The calls and requests
// themselves are counted by the shared metrics of gocommon (grpc_server_*, http_*). Every label takes a value from the
// fixed sets below, never an e-mail, a client id or an error text.
package metrics

import "github.com/prometheus/client_golang/prometheus"

// Sign in methods and results.
const (
	MethodPassword = "password"
	MethodPasskey  = "passkey"

	ResultOK          = "ok"
	ResultInvalid     = "invalid" // wrong credentials
	ResultRateLimited = "rate_limited"
	ResultError       = "error"
)

var (
	logins = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "identity_logins_total", Help: "Sign in attempts, by method (password, passkey) and result (ok, invalid, rate_limited, error).",
	}, []string{"method", "result"})
	tokens = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "identity_tokens_issued_total", Help: "Token responses issued by the token endpoint, by grant type.",
	}, []string{"grant"})
	registrations = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "identity_registrations_total", Help: "Self registrations, by result (ok, rate_limited, error).",
	}, []string{"result"})
)

// Collectors are the collectors to give to gocommon's metrics.NewRegistry.
func Collectors() []prometheus.Collector {
	return []prometheus.Collector{logins, tokens, registrations}
}

// Login records a sign in attempt.
func Login(method, result string) { logins.WithLabelValues(method, result).Inc() }

// TokenIssued records a successful token response. grant is the grant_type of a known grant (the caller only passes
// the ones the endpoint handles).
func TokenIssued(grant string) { tokens.WithLabelValues(grant).Inc() }

// Registration records the result of a self registration.
func Registration(result string) { registrations.WithLabelValues(result).Inc() }
