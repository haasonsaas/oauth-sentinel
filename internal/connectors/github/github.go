// Package github implements the real GitHub OAuth-app + GitHub-App connector.
//
// Two complementary signals:
//
//   1. Credential authorizations — for orgs with SAML SSO enabled, this
//      lists every member's authorized OAuth tokens, PATs, and SSH keys.
//      This is the closest GitHub equivalent to Google's per-user
//      tokens.list. Endpoint: GET /orgs/{org}/credential-authorizations
//      Required scope: admin:org. SSO required.
//
//   2. Installations — every GitHub App installed at org scope.
//      Endpoint: GET /orgs/{org}/installations. Works on any org.
//
// We emit a Grant per (member, credential) for #1 and per (org, app) for #2.
// The native_id is the OAuth app's `app_id` (#1) or installation `app_slug` (#2).
//
// Auth: a personal access token (classic, with admin:org) or a fine-grained
// token with the equivalent permissions. GITHUB_TOKEN env var.
//
// Watch: polls /orgs/{org}/audit-log for token-related actions. Audit log
// requires GitHub Enterprise Cloud.
package github

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	gh "github.com/google/go-github/v66/github"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors"
)

type Config struct {
	// Token is a PAT or fine-grained token with admin:org on each Org.
	Token string

	// Orgs is the list of GitHub org logins to scan.
	Orgs []string

	// EnterpriseAuditLog enables polling /enterprises/{ent}/audit-log
	// instead of per-org audit logs. Set Enterprise to use it.
	Enterprise string
}

type Connector struct {
	cfg      Config
	client   *gh.Client
	appCache *appMetaCache
	loadErr  error
}

func New(cfg Config) *Connector {
	c := &Connector{cfg: cfg}
	if cfg.Token == "" {
		c.loadErr = errors.New("GITHUB_TOKEN not set")
		return c
	}
	if len(cfg.Orgs) == 0 {
		c.loadErr = errors.New("GITHUB_ORGS not set (comma-separated org logins)")
		return c
	}
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: cfg.Token})
	c.client = gh.NewClient(oauth2.NewClient(context.Background(), ts))
	c.appCache = newAppMetaCache(c.client)
	return c
}

func (c *Connector) Provider() pb.Provider { return pb.Provider_PROVIDER_GITHUB }
func (c *Connector) Mode() string          { return "real" }

func (c *Connector) Ready(ctx context.Context) (bool, string) {
	if c.loadErr != nil {
		return false, c.loadErr.Error()
	}
	user, _, err := c.client.Users.Get(ctx, "")
	if err != nil {
		return false, fmt.Sprintf("auth probe (users.get) failed: %v", err)
	}
	return true, fmt.Sprintf("authenticated as %s, scanning orgs: %s",
		user.GetLogin(), strings.Join(c.cfg.Orgs, ","))
}

// Scan walks every configured org and emits credential-authorizations +
// installed apps as Grants. Per-page fetch keeps memory flat on big orgs.
func (c *Connector) Scan(ctx context.Context, emit connectors.Emit) error {
	if c.loadErr != nil {
		return c.loadErr
	}
	for _, org := range c.cfg.Orgs {
		if err := c.scanCredentialAuthorizations(ctx, org, emit); err != nil {
			// Non-SSO orgs return 404 here; that's expected, not fatal.
			if !isNotFoundOrUnsupported(err) {
				return fmt.Errorf("credential-authorizations %s: %w", org, err)
			}
		}
		if err := c.scanInstallations(ctx, org, emit); err != nil {
			// 404 commonly means the login is a user, not an org; not fatal.
			if isNotFoundOrUnsupported(err) {
				continue
			}
			return fmt.Errorf("installations %s: %w", org, err)
		}
	}
	return nil
}

func (c *Connector) scanCredentialAuthorizations(ctx context.Context, org string, emit connectors.Emit) error {
	opts := &gh.CredentialAuthorizationsListOptions{ListOptions: gh.ListOptions{PerPage: 100}}
	for {
		page, resp, err := c.client.Organizations.ListCredentialAuthorizations(ctx, org, opts)
		if err != nil {
			return err
		}
		for _, ca := range page {
			emit(grantFromCredentialAuth(org, ca))
		}
		if resp.NextPage == 0 {
			return nil
		}
		opts.Page = resp.NextPage
	}
}

func (c *Connector) scanInstallations(ctx context.Context, org string, emit connectors.Emit) error {
	opts := &gh.ListOptions{PerPage: 100}
	for {
		page, resp, err := c.client.Organizations.ListInstallations(ctx, org, opts)
		if err != nil {
			return err
		}
		for _, inst := range page.Installations {
			emit(c.grantFromInstallation(ctx, org, inst))
		}
		if resp.NextPage == 0 {
			return nil
		}
		opts.Page = resp.NextPage
	}
}

// Revoke deletes a credential authorization. id is provider:org/login:credential_id.
func (c *Connector) Revoke(ctx context.Context, grantID string) error {
	if c.loadErr != nil {
		return c.loadErr
	}
	org, _, credID, err := parseGrantID(grantID)
	if err != nil {
		return err
	}
	_, err = c.client.Organizations.RemoveCredentialAuthorization(ctx, org, credID)
	return err
}

// Watch polls org audit logs for OAuth-related actions every 30s.
// Audit log API requires GitHub Enterprise Cloud; on free orgs the call
// returns 404 and we surface ErrWatchUnsupported.
func (c *Connector) Watch(ctx context.Context, emit connectors.EmitAudit) error {
	if c.loadErr != nil {
		return c.loadErr
	}
	cursor := time.Now().Add(-5 * time.Minute)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	for {
		for _, org := range c.cfg.Orgs {
			phrase := fmt.Sprintf("action:oauth_authorization.create created:>=%s", cursor.Format(time.RFC3339))
			opts := &gh.GetAuditLogOptions{Phrase: &phrase}
			entries, _, err := c.client.Organizations.GetAuditLog(ctx, org, opts)
			if err != nil {
				if isNotFoundOrUnsupported(err) {
					return connectors.ErrWatchUnsupported
				}
				return err
			}
			for _, e := range entries {
				if ev := auditEventFromEntry(org, e); ev != nil {
					emit(ev)
				}
			}
		}
		cursor = time.Now()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// --- shaping ----------------------------------------------------------------

func grantFromCredentialAuth(org string, ca *gh.CredentialAuthorization) *pb.Grant {
	scopes := make([]*pb.Scope, 0, len(ca.Scopes))
	for _, s := range ca.Scopes {
		scopes = append(scopes, &pb.Scope{Name: s, Display: s, Weight: scopeWeight(s)})
	}

	// app_id can be the registered OAuth-app id; treat it as the native_id.
	// For PATs and SSH keys (no app), we fall back to credential id.
	nativeID := fmt.Sprintf("%d", ca.GetCredentialID())
	if appID := ca.GetCredentialID(); appID != 0 && ca.GetCredentialType() == "OAuth app token" {
		nativeID = fmt.Sprintf("oauth-app:%d", appID)
	}

	return &pb.Grant{
		Id:       fmt.Sprintf("PROVIDER_GITHUB:%s/%s:%d", org, ca.GetLogin(), ca.GetCredentialID()),
		Provider: pb.Provider_PROVIDER_GITHUB,
		App: &pb.App{
			Provider:    pb.Provider_PROVIDER_GITHUB,
			NativeId:    nativeID,
			DisplayName: fmt.Sprintf("%s (%s)", ca.GetCredentialType(), ca.GetTokenLastEight()),
			Publisher:   "github.com",
		},
		UserEmail:  fmt.Sprintf("%s@github", ca.GetLogin()),
		UserId:     ca.GetLogin(),
		Scopes:     scopes,
		GrantedAt:  ghTime(ca.CredentialAuthorizedAt),
		LastUsedAt: ghTime(ca.CredentialAccessedAt),
	}
}

func (c *Connector) grantFromInstallation(ctx context.Context, org string, inst *gh.Installation) *pb.Grant {
	// Walk every permission via reflection — go-github's
	// InstallationPermissions has dozens of fields and grows; hardcoding
	// would silently drop new ones.
	scopes := walkPermissions(inst.GetPermissions())

	// Repository selection ("all" vs "selected") is its own blast-radius
	// signal, modeled as a synthetic scope so scoring sees it uniformly.
	if rs := repoSelectionScope(inst.GetRepositorySelection()); rs != nil {
		scopes = append(scopes, rs)
	}

	// Enrich the App with publisher metadata. Cached per slug.
	slug := inst.GetAppSlug()
	meta := c.appCache.Get(ctx, slug)

	displayName := slug
	if meta.Description != "" {
		// Use the slug as primary; description gives a hint without
		// blowing up the display column.
		displayName = slug
	}

	publisher := meta.OwnerLogin
	if publisher == "" {
		publisher = "unknown"
	}

	return &pb.Grant{
		Id:       fmt.Sprintf("PROVIDER_GITHUB:%s/installation:%d", org, inst.GetID()),
		Provider: pb.Provider_PROVIDER_GITHUB,
		App: &pb.App{
			Provider:          pb.Provider_PROVIDER_GITHUB,
			NativeId:          slug,
			DisplayName:       displayName,
			Publisher:         publisher,
			PublisherVerified: meta.Verified,
			HomepageUrl:       meta.HTMLURL,
		},
		UserEmail: fmt.Sprintf("%s@github", org),
		UserId:    org,
		Scopes:    scopes,
		GrantedAt: ghTime(inst.CreatedAt),
	}
}

func auditEventFromEntry(org string, e *gh.AuditEntry) *pb.AuditEvent {
	if e == nil {
		return nil
	}
	kind := pb.AuditEventKind_AUDIT_EVENT_KIND_UNSPECIFIED
	switch e.GetAction() {
	case "oauth_authorization.create":
		kind = pb.AuditEventKind_AUDIT_EVENT_KIND_GRANT_CREATED
	case "oauth_authorization.destroy":
		kind = pb.AuditEventKind_AUDIT_EVENT_KIND_GRANT_REVOKED
	case "oauth_access.use":
		kind = pb.AuditEventKind_AUDIT_EVENT_KIND_TOKEN_USED
	}
	// AuditEntry exposes action-specific fields via the Data map, not
	// typed accessors. Pull oauth_application_id (and the app name when
	// present) defensively — the fields are documented but not strict.
	nativeID, appName := "", ""
	if v, ok := e.Data["oauth_application_id"]; ok {
		nativeID = fmt.Sprintf("%v", v)
	}
	if v, ok := e.Data["name"]; ok {
		appName = fmt.Sprintf("%v", v)
	}
	return &pb.AuditEvent{
		Id:         e.GetDocumentID(),
		Provider:   pb.Provider_PROVIDER_GITHUB,
		Kind:       kind,
		OccurredAt: timestamppb.New(e.GetTimestamp().Time),
		UserEmail:  fmt.Sprintf("%s@github", e.GetActor()),
		App: &pb.App{
			Provider:    pb.Provider_PROVIDER_GITHUB,
			NativeId:    nativeID,
			DisplayName: appName,
		},
	}
}

// --- helpers ----------------------------------------------------------------

func parseGrantID(id string) (org, member string, credID int64, err error) {
	parts := strings.SplitN(id, ":", 3)
	if len(parts) != 3 || parts[0] != "PROVIDER_GITHUB" {
		return "", "", 0, fmt.Errorf("not a GitHub grant id: %q", id)
	}
	scope := strings.SplitN(parts[1], "/", 2)
	if len(scope) != 2 {
		return "", "", 0, fmt.Errorf("malformed grant id (org/login expected): %q", id)
	}
	org, member = scope[0], scope[1]
	if _, err = fmt.Sscanf(parts[2], "%d", &credID); err != nil {
		return "", "", 0, fmt.Errorf("bad credential id in %q: %w", id, err)
	}
	return org, member, credID, nil
}

func isNotFoundOrUnsupported(err error) bool {
	var er *gh.ErrorResponse
	if errors.As(err, &er) {
		return er.Response != nil && (er.Response.StatusCode == 404 ||
			er.Response.StatusCode == 410 ||
			er.Response.StatusCode == 422)
	}
	return false
}

func ghTime(t *gh.Timestamp) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(t.Time)
}

// scopeWeight maps GitHub OAuth scopes to a 0–100 risk weight.
// Calibrated so a single admin scope alone hits the scoring 60-cap.
func scopeWeight(s string) int32 {
	switch {
	case strings.HasPrefix(s, "admin:enterprise"), strings.HasPrefix(s, "admin:org"),
		strings.HasPrefix(s, "site_admin"), strings.HasPrefix(s, "delete_repo"):
		return 100
	case s == "repo", strings.HasPrefix(s, "workflow"), strings.HasPrefix(s, "write:packages"):
		return 80
	case strings.HasPrefix(s, "admin:public_key"), strings.HasPrefix(s, "admin:gpg_key"),
		strings.HasPrefix(s, "admin:repo_hook"):
		return 70
	case strings.HasPrefix(s, "user:email"), s == "user", strings.HasPrefix(s, "write:"):
		return 50
	case strings.HasPrefix(s, "read:"), strings.HasPrefix(s, "repo:status"),
		strings.HasPrefix(s, "public_repo"):
		return 25
	default:
		return 40
	}
}

// permissionWeight is defined in permissions.go.
