package ioc

import (
	"testing"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
)

func newLoadedSet(t *testing.T) *Set {
	t.Helper()
	s := NewSet()
	if err := s.LoadVendored(); err != nil {
		t.Fatalf("LoadVendored: %v", err)
	}
	return s
}

func TestMatchGrant_ClientID(t *testing.T) {
	s := newLoadedSet(t)
	g := &pb.Grant{
		Provider: pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
		App: &pb.App{
			Provider: pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
			NativeId: "110671459871-30f1spbu0hptbs60cb4vsmv79i7bbvqj.apps.googleusercontent.com",
		},
	}
	hits := s.MatchGrant(g)
	if len(hits) != 1 || hits[0].Id != "vercel-2026-04-client-id" {
		t.Fatalf("want single client_id hit, got %+v", hits)
	}
}

func TestMatchGrant_DisplayName_CaseInsensitive(t *testing.T) {
	s := newLoadedSet(t)
	g := &pb.Grant{
		Provider: pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
		App: &pb.App{
			Provider:    pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
			NativeId:    "not-a-known-client-id",
			DisplayName: "context", // lowercase on purpose
		},
	}
	hits := s.MatchGrant(g)
	if len(hits) != 1 || hits[0].Id != "vercel-2026-04-context-display-name" {
		t.Fatalf("want display_name hit, got %+v", hits)
	}
}

func TestMatchGrant_PublisherDomain_SuffixMatches(t *testing.T) {
	s := newLoadedSet(t)
	g := &pb.Grant{
		Provider: pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
		App: &pb.App{
			Provider:  pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
			NativeId:  "unrelated",
			Publisher: "app.context.inc",
		},
	}
	hits := s.MatchGrant(g)
	if len(hits) != 1 || hits[0].Id != "vercel-2026-04-context-publisher-domain" {
		t.Fatalf("want publisher_domain suffix hit, got %+v", hits)
	}
}

func TestMatchGrant_HomepageDomain_ExtractsHost(t *testing.T) {
	s := newLoadedSet(t)
	g := &pb.Grant{
		Provider: pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
		App: &pb.App{
			Provider:    pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
			NativeId:    "unrelated",
			HomepageUrl: "https://app.context.inc/login?foo=bar",
		},
	}
	hits := s.MatchGrant(g)
	if len(hits) != 1 || hits[0].Id != "vercel-2026-04-context-homepage-domain" {
		t.Fatalf("want homepage_domain hit, got %+v", hits)
	}
}

func TestMatchGrant_RejectsFalseSuffix(t *testing.T) {
	s := newLoadedSet(t)
	g := &pb.Grant{
		Provider: pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
		App: &pb.App{
			Provider:    pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
			NativeId:    "unrelated",
			Publisher:   "contextinc.com",     // not a sub-domain of context.inc
			HomepageUrl: "https://evil-context.inc/",
		},
	}
	if hits := s.MatchGrant(g); len(hits) != 0 {
		t.Fatalf("want zero hits, got %+v", hits)
	}
}

func TestMatchGrant_ProviderScoped(t *testing.T) {
	s := newLoadedSet(t)
	// Same display name, but emitted by a GitHub grant — must not match
	// a Google-only indicator.
	g := &pb.Grant{
		Provider: pb.Provider_PROVIDER_GITHUB,
		App: &pb.App{
			Provider:    pb.Provider_PROVIDER_GITHUB,
			NativeId:    "some-github-app",
			DisplayName: "Context",
		},
	}
	for _, hit := range s.MatchGrant(g) {
		if hit.Provider == pb.Provider_PROVIDER_GOOGLE_WORKSPACE {
			t.Fatalf("Google IOC %s matched a GitHub grant", hit.Id)
		}
	}
}

func TestLegacyMatch_StillWorks(t *testing.T) {
	s := newLoadedSet(t)
	if _, ok := s.Match(pb.Provider_PROVIDER_GOOGLE_WORKSPACE,
		"110671459871-30f1spbu0hptbs60cb4vsmv79i7bbvqj.apps.googleusercontent.com"); !ok {
		t.Fatal("legacy Match should still find client_id indicators")
	}
}

func TestHostOnly(t *testing.T) {
	cases := map[string]string{
		"context.inc":                          "context.inc",
		"https://app.context.inc/login":        "app.context.inc",
		"http://example.com:8080/x":            "example.com",
		"APP.CONTEXT.INC":                      "app.context.inc",
		"":                                     "",
		"  https://trailing.example.com/ ":     "trailing.example.com",
	}
	for in, want := range cases {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q) = %q, want %q", in, got, want)
		}
	}
}
