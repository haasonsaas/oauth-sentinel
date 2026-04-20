// Package fixture provides a connector that reads grants from a JSON file.
// It exists so the rest of the system — IOC matching, scoring, persistence,
// streaming RPCs — can be exercised end-to-end without real SaaS credentials.
package fixture

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors"
)

// Connector synthesizes grants from a JSON fixture file.
// The provider it pretends to be is set by the caller — useful for
// pretending to be Google during local testing.
type Connector struct {
	provider pb.Provider
	path     string
}

func New(provider pb.Provider, path string) *Connector {
	return &Connector{provider: provider, path: path}
}

func (c *Connector) Provider() pb.Provider { return c.provider }
func (c *Connector) Mode() string          { return "fixture" }

func (c *Connector) Ready(_ context.Context) (bool, string) {
	if _, err := os.Stat(c.path); err != nil {
		return false, fmt.Sprintf("fixture file missing: %s", c.path)
	}
	return true, "fixture file present"
}

type fixtureFile struct {
	Grants []fixtureGrant `json:"grants"`
}

type fixtureGrant struct {
	UserEmail        string    `json:"user_email"`
	UserID           string    `json:"user_id"`
	ClientID         string    `json:"client_id"`         // app native id
	DisplayName      string    `json:"display_name"`
	Publisher        string    `json:"publisher"`
	PublisherVerified bool     `json:"publisher_verified"`
	HomepageURL      string    `json:"homepage_url"`
	Scopes           []string  `json:"scopes"`
	GrantedAt        time.Time `json:"granted_at"`
	LastUsedAt       time.Time `json:"last_used_at"`
}

func (c *Connector) Scan(_ context.Context, emit connectors.Emit) error {
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return fmt.Errorf("read fixture: %w", err)
	}
	var ff fixtureFile
	if err := json.Unmarshal(raw, &ff); err != nil {
		return fmt.Errorf("parse fixture: %w", err)
	}
	for _, g := range ff.Grants {
		scopes := make([]*pb.Scope, 0, len(g.Scopes))
		for _, s := range g.Scopes {
			scopes = append(scopes, &pb.Scope{Name: s, Display: s, Weight: scopeWeight(s)})
		}
		grant := &pb.Grant{
			Id:        fmt.Sprintf("%s:%s:%s", c.provider.String(), g.UserEmail, g.ClientID),
			Provider:  c.provider,
			UserEmail: g.UserEmail,
			UserId:    g.UserID,
			App: &pb.App{
				Provider:           c.provider,
				NativeId:           g.ClientID,
				DisplayName:        g.DisplayName,
				Publisher:          g.Publisher,
				PublisherVerified:  g.PublisherVerified,
				HomepageUrl:        g.HomepageURL,
			},
			Scopes:     scopes,
			GrantedAt:  timestamppb.New(g.GrantedAt),
			LastUsedAt: timestamppb.New(g.LastUsedAt),
		}
		emit(grant)
	}
	return nil
}

func (c *Connector) Revoke(_ context.Context, _ string) error {
	// Fixture mode is read-only: pretending to revoke would mask bugs.
	return fmt.Errorf("fixture connector is read-only; revoke requires real connector")
}

func (c *Connector) Watch(_ context.Context, _ connectors.EmitAudit) error {
	return connectors.ErrWatchUnsupported
}

// scopeWeight is a coarse heuristic. Real connectors should override this
// with provider-specific knowledge (Google's per-scope risk taxonomy, etc.).
func scopeWeight(scope string) int32 {
	switch {
	case contains(scope, "admin"), contains(scope, "directory"):
		return 100
	case contains(scope, "mail.send"), contains(scope, "drive"), contains(scope, "gmail"):
		return 80
	case contains(scope, "write"), contains(scope, "manage"):
		return 60
	case contains(scope, "readonly"), contains(scope, "metadata"):
		return 20
	default:
		return 40
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
