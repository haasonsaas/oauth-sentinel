// Package google implements the real Google Workspace OAuth grant connector.
//
// Auth model: service account with domain-wide delegation.
//   - The SA impersonates AdminEmail to enumerate users in the customer.
//   - Then impersonates EACH user to call tokens.list — the only way to
//     read OAuth grants is per-user, so a tenant scan is O(users) RPCs.
//   - Reports API (admin.reports/v1) is hit as the admin only, for
//     the WatchAudit stream.
//
// Required workspace scopes (granted to the SA in Admin Console > Security >
// API Controls > Domain-wide delegation):
//
//   https://www.googleapis.com/auth/admin.directory.user.readonly
//   https://www.googleapis.com/auth/admin.directory.user.security
//   https://www.googleapis.com/auth/admin.reports.audit.readonly
//
// The .user.security scope is what unlocks tokens.list and tokens.delete.
package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	directory "google.golang.org/api/admin/directory/v1"
	reports "google.golang.org/api/admin/reports/v1"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors"
)

// Required OAuth scopes for the service account.
var (
	directoryScopes = []string{
		directory.AdminDirectoryUserReadonlyScope,
		directory.AdminDirectoryUserSecurityScope,
	}
	reportsScopes = []string{
		reports.AdminReportsAuditReadonlyScope,
	}
)

type Config struct {
	// CustomerID is the Workspace customer id. "my_customer" works when
	// the impersonated admin belongs to the target tenant.
	CustomerID string

	// AdminEmail is the super-admin used for users.list and the Reports API.
	AdminEmail string

	// CredentialsJSON is the raw service-account key bytes. Either this
	// or CredentialsPath must be set.
	CredentialsJSON []byte

	// CredentialsPath is a filesystem path to the SA key.
	CredentialsPath string

	// Domain optionally restricts users.list to a single domain when the
	// customer hosts multiple. Empty = all domains in the customer.
	Domain string
}

type Connector struct {
	cfg     Config
	creds   []byte // resolved JSON bytes
	loadErr error  // set when New could not read credentials
}

// New does eager validation: reads the credentials file, parses it, and
// records any error. Ready() and Scan() surface that error verbatim so
// users can fix configuration without restarting the daemon.
func New(cfg Config) *Connector {
	c := &Connector{cfg: cfg}
	switch {
	case len(cfg.CredentialsJSON) > 0:
		c.creds = cfg.CredentialsJSON
	case cfg.CredentialsPath != "":
		raw, err := os.ReadFile(cfg.CredentialsPath)
		if err != nil {
			c.loadErr = fmt.Errorf("read credentials %s: %w", cfg.CredentialsPath, err)
			return c
		}
		c.creds = raw
	default:
		c.loadErr = errors.New("no credentials configured (set CredentialsJSON or CredentialsPath)")
		return c
	}
	if cfg.CustomerID == "" {
		c.cfg.CustomerID = "my_customer"
	}
	if cfg.AdminEmail == "" {
		c.loadErr = errors.New("AdminEmail is required (super-admin for impersonation)")
		return c
	}
	// Verify the JSON parses as a service-account key — fail fast on
	// user keys or malformed files.
	var probe struct {
		Type        string `json:"type"`
		ClientEmail string `json:"client_email"`
	}
	if err := json.Unmarshal(c.creds, &probe); err != nil {
		c.loadErr = fmt.Errorf("parse credentials JSON: %w", err)
		return c
	}
	if probe.Type != "service_account" {
		c.loadErr = fmt.Errorf("credentials are not a service account (type=%q); domain-wide delegation requires a service account key", probe.Type)
	}
	return c
}

func (c *Connector) Provider() pb.Provider { return pb.Provider_PROVIDER_GOOGLE_WORKSPACE }
func (c *Connector) Mode() string          { return "real" }

func (c *Connector) Ready(ctx context.Context) (bool, string) {
	if c.loadErr != nil {
		return false, c.loadErr.Error()
	}
	// Cheap auth probe: try to construct a directory client as the admin.
	if _, err := c.directoryClient(ctx, c.cfg.AdminEmail); err != nil {
		return false, fmt.Sprintf("directory auth as %s failed: %v", c.cfg.AdminEmail, err)
	}
	return true, fmt.Sprintf("authenticated as %s, customer=%s", c.cfg.AdminEmail, c.cfg.CustomerID)
}

// Scan walks every user in the customer, lists their OAuth tokens, and
// emits a Grant per (user, app) pair.
//
// Per-user impersonation is required by the API — Google does not expose
// a tenant-wide token listing. We pace the per-user calls with a small
// delay so we don't trip the 240 QPS / project quota on big tenants.
func (c *Connector) Scan(ctx context.Context, emit connectors.Emit) error {
	if c.loadErr != nil {
		return c.loadErr
	}

	dirAdmin, err := c.directoryClient(ctx, c.cfg.AdminEmail)
	if err != nil {
		return fmt.Errorf("directory client as admin: %w", err)
	}

	// Stream users page by page to keep memory flat on large tenants.
	pageToken := ""
	for {
		call := dirAdmin.Users.List().
			Customer(c.cfg.CustomerID).
			MaxResults(500).
			Projection("basic").
			OrderBy("email")
		if c.cfg.Domain != "" {
			call = call.Domain(c.cfg.Domain)
		}
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		page, err := call.Context(ctx).Do()
		if err != nil {
			return fmt.Errorf("users.list: %w", err)
		}

		for _, u := range page.Users {
			if u.Suspended || u.Archived {
				continue
			}
			if err := c.scanUser(ctx, u, emit); err != nil {
				// One user's failure shouldn't kill the whole scan.
				// Surface as an error grant by emitting a synthetic record? Skip for now.
				continue
			}
			// Soft pacing — keeps us well under the 240 QPS quota even on big tenants.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}

		if page.NextPageToken == "" {
			return nil
		}
		pageToken = page.NextPageToken
	}
}

func (c *Connector) scanUser(ctx context.Context, u *directory.User, emit connectors.Emit) error {
	dirUser, err := c.directoryClient(ctx, u.PrimaryEmail)
	if err != nil {
		return fmt.Errorf("impersonate %s: %w", u.PrimaryEmail, err)
	}
	tokens, err := dirUser.Tokens.List(u.PrimaryEmail).Context(ctx).Do()
	if err != nil {
		return fmt.Errorf("tokens.list %s: %w", u.PrimaryEmail, err)
	}
	for _, t := range tokens.Items {
		emit(grantFromToken(u, t))
	}
	return nil
}

// Revoke deletes one OAuth token. The id is provider:user_email:client_id
// to match what we emit in Scan.
func (c *Connector) Revoke(ctx context.Context, grantID string) error {
	if c.loadErr != nil {
		return c.loadErr
	}
	email, clientID, err := parseGrantID(grantID)
	if err != nil {
		return err
	}
	dirAdmin, err := c.directoryClient(ctx, c.cfg.AdminEmail)
	if err != nil {
		return err
	}
	if err := dirAdmin.Tokens.Delete(email, clientID).Context(ctx).Do(); err != nil {
		return fmt.Errorf("tokens.delete %s/%s: %w", email, clientID, err)
	}
	// Force a session reset so existing access tokens are invalidated too.
	// This is a separate API call; ignore "not found" since suspended
	// users can't be signed out.
	_ = dirAdmin.Users.SignOut(email).Context(ctx).Do()
	return nil
}

// Watch subscribes to the Reports API token activity stream.
// We poll every 30s with a high-water-mark cursor, since Google's
// audit log is eventually-consistent (events lag 1–2 minutes).
func (c *Connector) Watch(ctx context.Context, emit connectors.EmitAudit) error {
	if c.loadErr != nil {
		return c.loadErr
	}
	rep, err := c.reportsClient(ctx)
	if err != nil {
		return err
	}

	cursor := time.Now().Add(-5 * time.Minute)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	for {
		page, err := rep.Activities.
			List("all", "token").
			StartTime(cursor.Format(time.RFC3339)).
			Context(ctx).Do()
		if err != nil {
			return fmt.Errorf("reports.activities.list: %w", err)
		}
		for _, item := range page.Items {
			if ev := auditEventFromActivity(item); ev != nil {
				emit(ev)
			}
		}
		if page.Items != nil && len(page.Items) > 0 {
			// Activities are returned newest-first.
			if t, err := time.Parse(time.RFC3339, page.Items[0].Id.Time); err == nil {
				cursor = t.Add(time.Second)
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// --- auth helpers ------------------------------------------------------------

// directoryClient returns an Admin Directory client impersonating subject.
// We re-construct per call because the JWT subject is the impersonation
// boundary and clients are cheap; if this becomes hot we can pool by subject.
func (c *Connector) directoryClient(ctx context.Context, subject string) (*directory.Service, error) {
	ts, err := c.tokenSource(ctx, subject, directoryScopes)
	if err != nil {
		return nil, err
	}
	return directory.NewService(ctx, option.WithTokenSource(ts))
}

func (c *Connector) reportsClient(ctx context.Context) (*reports.Service, error) {
	ts, err := c.tokenSource(ctx, c.cfg.AdminEmail, reportsScopes)
	if err != nil {
		return nil, err
	}
	return reports.NewService(ctx, option.WithTokenSource(ts))
}

func (c *Connector) tokenSource(ctx context.Context, subject string, scopes []string) (oauth2.TokenSource, error) {
	jwtCfg, err := google.JWTConfigFromJSON(c.creds, scopes...)
	if err != nil {
		return nil, fmt.Errorf("parse SA key: %w", err)
	}
	jwtCfg.Subject = subject
	return jwtCfg.TokenSource(ctx), nil
}

// --- shaping -----------------------------------------------------------------

func grantFromToken(u *directory.User, t *directory.Token) *pb.Grant {
	scopes := make([]*pb.Scope, 0, len(t.Scopes))
	for _, s := range t.Scopes {
		scopes = append(scopes, &pb.Scope{
			Name:    s,
			Display: scopeDisplay(s),
			Weight:  scopeWeight(s),
		})
	}
	return &pb.Grant{
		Id:       fmt.Sprintf("PROVIDER_GOOGLE_WORKSPACE:%s:%s", u.PrimaryEmail, t.ClientId),
		Provider: pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
		App: &pb.App{
			Provider:          pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
			NativeId:          t.ClientId,
			DisplayName:       t.DisplayText,
			PublisherVerified: false, // Tokens API doesn't expose publisher verification
		},
		UserEmail: u.PrimaryEmail,
		UserId:    u.Id,
		Scopes:    scopes,
		// tokens.list does not return granted_at or last_used_at directly;
		// those come from the Reports API correlation. Leave nil for now.
	}
}

func auditEventFromActivity(a *reports.Activity) *pb.AuditEvent {
	if a == nil || a.Id == nil || len(a.Events) == 0 {
		return nil
	}
	occurred, _ := time.Parse(time.RFC3339, a.Id.Time)
	ev := a.Events[0]

	kind := pb.AuditEventKind_AUDIT_EVENT_KIND_UNSPECIFIED
	switch ev.Name {
	case "authorize":
		kind = pb.AuditEventKind_AUDIT_EVENT_KIND_GRANT_CREATED
	case "revoke":
		kind = pb.AuditEventKind_AUDIT_EVENT_KIND_GRANT_REVOKED
	case "request":
		kind = pb.AuditEventKind_AUDIT_EVENT_KIND_TOKEN_USED
	}

	var clientID, appName string
	scopes := []*pb.Scope{}
	for _, p := range ev.Parameters {
		switch p.Name {
		case "client_id":
			clientID = p.Value
		case "app_name":
			appName = p.Value
		case "scope":
			for _, s := range p.MultiValue {
				scopes = append(scopes, &pb.Scope{Name: s, Display: scopeDisplay(s), Weight: scopeWeight(s)})
			}
		}
	}

	raw, _ := json.Marshal(a)
	return &pb.AuditEvent{
		Id:         fmt.Sprintf("%d", a.Id.UniqueQualifier),
		Provider:   pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
		Kind:       kind,
		OccurredAt: timestamppb.New(occurred),
		UserEmail:  emailOf(a.Actor),
		App: &pb.App{
			Provider:    pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
			NativeId:    clientID,
			DisplayName: appName,
		},
		Scopes:  scopes,
		RawJson: string(raw),
	}
}

func emailOf(actor *reports.ActivityActor) string {
	if actor == nil {
		return ""
	}
	return actor.Email
}

func parseGrantID(id string) (email, clientID string, err error) {
	parts := strings.SplitN(id, ":", 3)
	if len(parts) != 3 || parts[0] != "PROVIDER_GOOGLE_WORKSPACE" {
		return "", "", fmt.Errorf("not a Google grant id: %q", id)
	}
	return parts[1], parts[2], nil
}

// scopeDisplay collapses Google's verbose scope URLs to a short label.
func scopeDisplay(s string) string {
	if i := strings.LastIndex(s, "/auth/"); i >= 0 {
		return s[i+len("/auth/"):]
	}
	return s
}

// scopeWeight is the per-scope risk contribution. Calibrated so a single
// admin scope alone hits the 60-cap in scoring.
func scopeWeight(s string) int32 {
	switch {
	case strings.Contains(s, "/admin.directory") || strings.Contains(s, "/admin.reports"):
		return 100
	case strings.Contains(s, "/cloud-platform"):
		return 90
	case strings.Contains(s, "gmail.send") || strings.Contains(s, "gmail.modify") ||
		strings.Contains(s, "gmail.compose") || strings.HasSuffix(s, "/auth/gmail"):
		return 80
	case strings.Contains(s, "drive") && !strings.Contains(s, "readonly") && !strings.Contains(s, "metadata"):
		return 70
	case strings.Contains(s, "calendar") && !strings.Contains(s, "readonly"):
		return 50
	case strings.Contains(s, "readonly") || strings.Contains(s, "metadata"):
		return 20
	default:
		return 40
	}
}
