// Package slack implements the real Slack admin-apps connector.
//
// Slack's grant model is workspace-shaped: an app is "approved" or
// "restricted" per workspace by an org admin. We emit a Grant per
// (workspace, app), with the installer surfaced via UserEmail.
//
// Endpoints used:
//
//   admin.apps.approved.list   — approved third-party apps per team
//   admin.apps.restricted.list — explicitly restricted apps (info only)
//   admin.apps.uninstall       — revoke
//   audit-logs (Enterprise)    — Watch stream via api.slack.com/audit/v1/logs
//
// Auth: user OAuth token from a workspace admin, with admin.apps:read
// (and admin.apps:write for revoke). Enterprise Grid required for the
// admin.* APIs and the audit-log endpoint.
package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors"
)

type Config struct {
	// Token is a user OAuth token (xoxp-...) for a workspace admin.
	Token string

	// TeamIDs scopes the scan to specific Slack workspaces. Empty = all
	// workspaces in the Enterprise Grid (admin.apps.approved.list returns
	// every team the admin can see).
	TeamIDs []string

	// HTTPClient overrides the default; useful for tests.
	HTTPClient *http.Client
}

type Connector struct {
	cfg     Config
	http    *http.Client
	loadErr error
}

func New(cfg Config) *Connector {
	c := &Connector{cfg: cfg}
	if cfg.Token == "" {
		c.loadErr = errors.New("SLACK_TOKEN not set (need a workspace admin xoxp- token)")
		return c
	}
	c.http = cfg.HTTPClient
	if c.http == nil {
		c.http = &http.Client{Timeout: 30 * time.Second}
	}
	return c
}

func (c *Connector) Provider() pb.Provider { return pb.Provider_PROVIDER_SLACK }
func (c *Connector) Mode() string          { return "real" }

func (c *Connector) Ready(ctx context.Context) (bool, string) {
	if c.loadErr != nil {
		return false, c.loadErr.Error()
	}
	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		User  string `json:"user"`
		Team  string `json:"team"`
	}
	if err := c.call(ctx, "auth.test", nil, &resp); err != nil {
		return false, fmt.Sprintf("auth.test failed: %v", err)
	}
	if !resp.OK {
		return false, fmt.Sprintf("auth.test returned not-ok: %s", resp.Error)
	}
	return true, fmt.Sprintf("authenticated as %s in team %s", resp.User, resp.Team)
}

// Scan iterates approved apps across requested teams (or all teams if
// none specified). Pagination via cursor keeps memory flat.
func (c *Connector) Scan(ctx context.Context, emit connectors.Emit) error {
	if c.loadErr != nil {
		return c.loadErr
	}
	teams := c.cfg.TeamIDs
	if len(teams) == 0 {
		teams = []string{""} // empty team_id -> all teams the admin can see
	}
	for _, team := range teams {
		if err := c.scanApprovedApps(ctx, team, emit); err != nil {
			return fmt.Errorf("approved-apps team=%s: %w", team, err)
		}
	}
	return nil
}

type approvedApp struct {
	App struct {
		ID            string   `json:"id"`
		Name          string   `json:"name"`
		AppHomepageURL string  `json:"app_homepage_url"`
		IsAppDirectoryApproved bool `json:"is_app_directory_approved"`
		Scopes        []string `json:"scopes"`
	} `json:"app"`
	TeamID         string `json:"team_id"`
	LastResolvedBy struct {
		UserID    string `json:"user_id"`
		Email     string `json:"email"`
		Timestamp string `json:"timestamp"`
	} `json:"last_resolved_by"`
	DateUpdated int64 `json:"date_updated"`
}

func (c *Connector) scanApprovedApps(ctx context.Context, teamID string, emit connectors.Emit) error {
	cursor := ""
	for {
		params := url.Values{}
		params.Set("limit", "200")
		if teamID != "" {
			params.Set("team_id", teamID)
		}
		if cursor != "" {
			params.Set("cursor", cursor)
		}
		var resp struct {
			OK               bool          `json:"ok"`
			Error            string        `json:"error"`
			ApprovedApps     []approvedApp `json:"approved_apps"`
			ResponseMetadata struct {
				NextCursor string `json:"next_cursor"`
			} `json:"response_metadata"`
		}
		if err := c.call(ctx, "admin.apps.approved.list", params, &resp); err != nil {
			return err
		}
		if !resp.OK {
			if resp.Error == "not_an_enterprise" || resp.Error == "missing_scope" {
				return connectors.ErrWatchUnsupported
			}
			return fmt.Errorf("admin.apps.approved.list: %s", resp.Error)
		}
		for _, a := range resp.ApprovedApps {
			emit(grantFromApprovedApp(a))
		}
		if resp.ResponseMetadata.NextCursor == "" {
			return nil
		}
		cursor = resp.ResponseMetadata.NextCursor
	}
}

// Revoke uninstalls an app from a workspace.
// id is provider:team_id:app_id.
func (c *Connector) Revoke(ctx context.Context, grantID string) error {
	if c.loadErr != nil {
		return c.loadErr
	}
	teamID, appID, err := parseGrantID(grantID)
	if err != nil {
		return err
	}
	params := url.Values{}
	params.Set("app_id", appID)
	params.Set("team_ids", teamID)
	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := c.call(ctx, "admin.apps.uninstall", params, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("admin.apps.uninstall: %s", resp.Error)
	}
	return nil
}

// Watch polls the Enterprise audit log for app_installed / app_uninstalled events.
// Available only on Enterprise Grid + Audit Logs API enabled.
func (c *Connector) Watch(ctx context.Context, emit connectors.EmitAudit) error {
	if c.loadErr != nil {
		return c.loadErr
	}
	cursor := time.Now().Add(-5 * time.Minute).Unix()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	for {
		params := url.Values{}
		params.Set("limit", "200")
		params.Set("oldest", fmt.Sprintf("%d", cursor))
		params.Set("action", "app_installed")
		var resp struct {
			Entries []struct {
				ID       string `json:"id"`
				DateCreate int64 `json:"date_create"`
				Action   string `json:"action"`
				Actor    struct {
					User struct {
						ID    string `json:"id"`
						Email string `json:"email"`
					} `json:"user"`
				} `json:"actor"`
				Entity struct {
					App struct {
						ID   string `json:"id"`
						Name string `json:"name"`
					} `json:"app"`
				} `json:"entity"`
			} `json:"entries"`
			ResponseMetadata struct {
				NextCursor string `json:"next_cursor"`
			} `json:"response_metadata"`
		}
		if err := c.callRaw(ctx, "https://api.slack.com/audit/v1/logs", params, &resp); err != nil {
			// Audit logs API requires Enterprise + a config token; fail soft.
			return connectors.ErrWatchUnsupported
		}
		for _, e := range resp.Entries {
			emit(&pb.AuditEvent{
				Id:         e.ID,
				Provider:   pb.Provider_PROVIDER_SLACK,
				Kind:       pb.AuditEventKind_AUDIT_EVENT_KIND_GRANT_CREATED,
				OccurredAt: timestamppb.New(time.Unix(e.DateCreate, 0)),
				UserEmail:  e.Actor.User.Email,
				App: &pb.App{
					Provider:    pb.Provider_PROVIDER_SLACK,
					NativeId:    e.Entity.App.ID,
					DisplayName: e.Entity.App.Name,
				},
			})
			if e.DateCreate > cursor {
				cursor = e.DateCreate + 1
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// --- shaping -----------------------------------------------------------------

func grantFromApprovedApp(a approvedApp) *pb.Grant {
	scopes := make([]*pb.Scope, 0, len(a.App.Scopes))
	for _, s := range a.App.Scopes {
		scopes = append(scopes, &pb.Scope{Name: s, Display: s, Weight: scopeWeight(s)})
	}
	return &pb.Grant{
		Id:       fmt.Sprintf("PROVIDER_SLACK:%s:%s", a.TeamID, a.App.ID),
		Provider: pb.Provider_PROVIDER_SLACK,
		App: &pb.App{
			Provider:           pb.Provider_PROVIDER_SLACK,
			NativeId:           a.App.ID,
			DisplayName:        a.App.Name,
			HomepageUrl:        a.App.AppHomepageURL,
			PublisherVerified:  a.App.IsAppDirectoryApproved,
		},
		UserEmail: a.LastResolvedBy.Email,
		UserId:    a.LastResolvedBy.UserID,
		Scopes:    scopes,
		GrantedAt: timestamppb.New(time.Unix(a.DateUpdated, 0)),
	}
}

// --- HTTP plumbing -----------------------------------------------------------

func (c *Connector) call(ctx context.Context, method string, params url.Values, out any) error {
	return c.callRaw(ctx, "https://slack.com/api/"+method, params, out)
}

func (c *Connector) callRaw(ctx context.Context, fullURL string, params url.Values, out any) error {
	if params == nil {
		params = url.Values{}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, strings.NewReader(params.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("slack %s: HTTP %d: %s", fullURL, resp.StatusCode, string(body))
	}
	return json.Unmarshal(body, out)
}

func parseGrantID(id string) (teamID, appID string, err error) {
	parts := strings.SplitN(id, ":", 3)
	if len(parts) != 3 || parts[0] != "PROVIDER_SLACK" {
		return "", "", fmt.Errorf("not a Slack grant id: %q", id)
	}
	return parts[1], parts[2], nil
}

// scopeWeight maps Slack scopes to risk. Slack scopes are dot-separated
// (e.g. "chat:write", "admin.apps:write") so prefix matching works well.
func scopeWeight(s string) int32 {
	switch {
	case strings.HasPrefix(s, "admin."):
		return 100
	case s == "users:write" || s == "users.profile:write" ||
		strings.HasPrefix(s, "tokens.basic"):
		return 90
	case s == "chat:write" || s == "files:write" ||
		s == "channels:manage" || s == "groups:write" || s == "im:write":
		return 70
	case strings.HasSuffix(s, ":history"):
		return 60
	case strings.HasSuffix(s, ":read") || strings.HasPrefix(s, "team:read"):
		return 25
	default:
		return 40
	}
}
