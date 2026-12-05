package audit

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/huponx/identity/internal/token"
)

// Tokens signs the tokens identity sends to the audit service. Identity is the issuer: it has no client secret to ask
// itself for a token, so it signs a service token (subject = client id = "identity") with its own key. The token
// carries only what audit needs from it: to record events and to anonymize a deleted user.
type Tokens struct {
	Issuer *token.Service
	// ClientID is the name of this service in the events (default "identity").
	ClientID string
	TTL      time.Duration

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	raw string
	exp time.Time
}

// Permissions identity holds at audit.
var Permissions = []string{"audit:event:write", "audit:privacy:anonymize"}

// ServiceToken implements grpcclient.TokenProvider.
func (t *Tokens) ServiceToken(_ context.Context, audience string) (string, error) {
	if t.Issuer == nil {
		return "", errors.New("audit tokens: no issuer")
	}
	ttl := t.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	id := t.ClientID
	if id == "" {
		id = "identity"
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.cache[audience]; ok && now.Before(c.exp) {
		return c.raw, nil
	}
	raw, _, err := t.Issuer.Access(token.AccessParams{Subject: id, ClientID: id, Audience: audience, Perms: Permissions, TTL: ttl})
	if err != nil {
		return "", err
	}
	if t.cache == nil {
		t.cache = map[string]cached{}
	}
	t.cache[audience] = cached{raw: raw, exp: now.Add(ttl / 2)}
	return raw, nil
}

// ExchangeToken is not supported: identity acts for itself only.
func (t *Tokens) ExchangeToken(context.Context, string, string, ...string) (string, error) {
	return "", errors.New("audit tokens: exchange is not supported")
}
