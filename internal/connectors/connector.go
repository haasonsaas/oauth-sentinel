package connectors

import (
	"context"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
)

// Emit is the callback connectors call for each grant they discover.
// Connectors should not block in this function — the server forwards the
// grant to the streaming RPC and returns quickly.
type Emit func(*pb.Grant)

// EmitAudit is the equivalent for streaming audit events.
type EmitAudit func(*pb.AuditEvent)

// Connector is the contract every SaaS plugin satisfies.
//
// Connectors live in-process today (one binary, multiple providers), but the
// interface stays free of HTTP/Connect types so we can split them into
// out-of-process workers later without changing call sites.
type Connector interface {
	// Provider identifies which SaaS this connector covers.
	Provider() pb.Provider

	// Mode is "real" or "fixture" — real connectors hit live APIs,
	// fixture connectors read from disk for local testing.
	Mode() string

	// Ready reports whether the connector can scan right now (auth ok,
	// dependencies reachable). The detail string explains a "false".
	Ready(ctx context.Context) (bool, string)

	// Scan walks every grant the connector can see and calls emit for each.
	// Returning an error aborts the scan for this connector only.
	Scan(ctx context.Context, emit Emit) error

	// Revoke deletes a grant by id. Idempotent.
	// Returning nil means the grant is gone (or was already gone).
	Revoke(ctx context.Context, grantID string) error

	// Watch streams audit events. Implementations that don't have an audit
	// stream should return ErrWatchUnsupported immediately so the server
	// can skip them.
	Watch(ctx context.Context, emit EmitAudit) error
}

// Registry holds the configured connectors keyed by provider.
// One connector per provider — for now we don't support multi-tenant
// (e.g. two Google Workspaces in the same daemon).
type Registry struct {
	byProvider map[pb.Provider]Connector
}

func NewRegistry() *Registry {
	return &Registry{byProvider: map[pb.Provider]Connector{}}
}

func (r *Registry) Register(c Connector) {
	r.byProvider[c.Provider()] = c
}

func (r *Registry) Get(p pb.Provider) (Connector, bool) {
	c, ok := r.byProvider[p]
	return c, ok
}

func (r *Registry) All() []Connector {
	out := make([]Connector, 0, len(r.byProvider))
	for _, c := range r.byProvider {
		out = append(out, c)
	}
	return out
}
