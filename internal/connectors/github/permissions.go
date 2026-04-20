package github

import (
	"reflect"
	"strings"

	gh "github.com/google/go-github/v66/github"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
)

// walkPermissions enumerates every set field on go-github's
// InstallationPermissions struct and emits one Scope per non-nil entry.
// Reflection is the right tool here: hardcoding the 30+ fields would mean
// silently dropping new permissions every time GitHub ships one.
func walkPermissions(p *gh.InstallationPermissions) []*pb.Scope {
	if p == nil {
		return nil
	}
	val := reflect.ValueOf(p).Elem()
	typ := val.Type()

	out := make([]*pb.Scope, 0, val.NumField())
	for i := 0; i < val.NumField(); i++ {
		f := val.Field(i)
		if f.Kind() != reflect.Pointer || f.IsNil() {
			continue
		}
		// Permissions are *string in go-github.
		if f.Elem().Kind() != reflect.String {
			continue
		}
		access := f.Elem().String()
		if access == "" || access == "none" {
			continue
		}
		name := snakeCase(typ.Field(i).Name)
		out = append(out, &pb.Scope{
			Name:    "permission:" + name + "=" + access,
			Display: name + "=" + access,
			Weight:  permissionWeight(name, access),
		})
	}
	return out
}

// snakeCase converts "OrganizationAdministration" -> "organization_administration".
// We use it to align Go field names with the GitHub API permission names
// the docs and audit log refer to (so users searching for "secrets" in
// the output find "secrets=write" not "Secrets=write").
func snakeCase(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && r >= 'A' && r <= 'Z' {
			prev := rune(s[i-1])
			if prev < 'A' || prev > 'Z' {
				b.WriteByte('_')
			}
		}
		if r >= 'A' && r <= 'Z' {
			r = r + ('a' - 'A')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// permissionTier classifies GitHub-App permissions by blast radius.
// Tier 1 = an attacker with this permission can compromise the org or
// the supply chain (admin, secrets, members, self-hosted runners).
// Tier 2 = an attacker can rewrite or exfiltrate code/CI artifacts.
// Tier 3 = repo-metadata write surface (issues, PRs, statuses).
// Tier 4 = everything else, defaults to read-only metadata.
//
// A "write" or "admin" access on a tier-1 permission alone should land
// the install at HIGH/CRITICAL — that's the property we calibrate to.
var (
	tier1Permissions = map[string]bool{
		"administration":                    true,
		"organization_administration":       true,
		"organization_secrets":              true,
		"secrets":                           true,
		"members":                           true,
		"organization_self_hosted_runners":  true,
		"organization_user_blocking":        true,
		"organization_personal_access_tokens": true,
		"organization_personal_access_token_requests": true,
	}
	tier2Permissions = map[string]bool{
		"contents":            true,
		"actions":             true,
		"workflows":           true,
		"packages":            true,
		"deployments":         true,
		"repository_hooks":    true,
		"organization_hooks":  true,
		"organization_packages": true,
		"environments":        true,
	}
	tier3Permissions = map[string]bool{
		"issues":               true,
		"pull_requests":        true,
		"pages":                true,
		"statuses":             true,
		"checks":               true,
		"discussions":          true,
		"organization_projects": true,
		"repository_projects":  true,
	}
)

// permissionWeight returns 0–100 per (name, access).
//   read   on tier1 = 60 — read access to secrets/admin is itself sensitive
//   write  on tier1 = 100 — full org compromise potential
//   read   on tier2 = 30
//   write  on tier2 = 75 — supply chain compromise potential
//   write  on tier3 = 35
//   read on metadata = 5
func permissionWeight(name, access string) int32 {
	if access == "" || access == "none" {
		return 0
	}
	isWrite := access == "write" || access == "admin"

	switch {
	case tier1Permissions[name]:
		if isWrite {
			return 100
		}
		return 60
	case tier2Permissions[name]:
		if isWrite {
			return 75
		}
		return 30
	case tier3Permissions[name]:
		if isWrite {
			return 35
		}
		return 15
	case name == "metadata":
		return 5
	default:
		if isWrite {
			return 40
		}
		return 15
	}
}

// repoSelectionScope emits a synthetic scope describing whether the
// installation is granted access to all repos or a selected list.
// "all" is the dangerous variant — an attacker with the install token
// reaches every repo in the org.
func repoSelectionScope(selection string) *pb.Scope {
	if selection == "" {
		return nil
	}
	weight := int32(20) // selected
	if selection == "all" {
		weight = 60
	}
	return &pb.Scope{
		Name:    "repository_selection=" + selection,
		Display: "repository_selection=" + selection,
		Weight:  weight,
	}
}
