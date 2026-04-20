package github

import (
	"context"
	"strings"
	"sync"

	gh "github.com/google/go-github/v66/github"
)

// appMeta is the per-slug metadata we fetch once via Apps.Get and reuse
// across every installation of that slug. Without this cache, an org with
// 30 installs hits Apps.Get 30 times; with it, exactly once.
type appMeta struct {
	Slug        string
	OwnerLogin  string
	OwnerType   string // "User" or "Organization"
	Description string
	HTMLURL     string
	Verified    bool // computed: first-party or otherwise trusted
}

type appMetaCache struct {
	mu     sync.Mutex
	byKey  map[string]*appMeta
	client *gh.Client
}

func newAppMetaCache(client *gh.Client) *appMetaCache {
	return &appMetaCache{client: client, byKey: map[string]*appMeta{}}
}

// firstPartyOwners are GitHub-owned login names. Apps owned by these
// accounts are GitHub itself shipping functionality (Dependabot, Actions,
// Copilot, code scanning, etc.) and should be treated as verified.
var firstPartyOwners = map[string]bool{
	"github":         true,
	"dependabot":     true,
	"github-actions": true,
	"github-camo":    true,
	"copilot":        true,
}

// Get returns metadata for slug, fetching once and caching forever for the
// connector's lifetime. Negative results (Apps.Get failed for whatever
// reason) are also cached so we don't keep retrying — the next scan will
// re-instantiate the cache and try again.
func (c *appMetaCache) Get(ctx context.Context, slug string) *appMeta {
	c.mu.Lock()
	defer c.mu.Unlock()

	if m, ok := c.byKey[slug]; ok {
		return m
	}

	m := &appMeta{Slug: slug}
	app, _, err := c.client.Apps.Get(ctx, slug)
	if err == nil && app != nil {
		m.OwnerLogin = app.GetOwner().GetLogin()
		m.OwnerType = app.GetOwner().GetType()
		m.Description = app.GetDescription()
		m.HTMLURL = app.GetHTMLURL()
	}
	m.Verified = firstPartyOwners[strings.ToLower(m.OwnerLogin)]
	c.byKey[slug] = m
	return m
}
