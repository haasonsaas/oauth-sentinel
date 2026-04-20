// Package scoring computes a RiskScore for a Grant.
//
// Design principles, hard-won during the first real GitHub scan:
//
//   1. The IOC match short-circuits everything else. If we know the app
//      is bad, the score is 100, period. No averaging with publisher
//      trust or scope analysis.
//
//   2. The highest-weight single scope is the FLOOR of the score, not
//      a contributor to a sum. One administration:write permission means
//      "this app can compromise the org" regardless of how many other
//      benign permissions it requests; ten metadata:read permissions do
//      not add up to one administration:write.
//
//   3. Breadth matters but secondarily. Many high-weight permissions
//      collectively raise the score by a small bump above the floor.
//
//   4. Publisher trust is a SCALER on the floor — verified first-party
//      apps get a meaningful discount; unknown publishers get a small
//      bump. This is what stops Dependabot from showing as HIGH.
//
//   5. Reasons are human-readable and enumerated. Every contribution to
//      the final score appears as a reason so a human can audit "why
//      did this app score 75?" without re-running the math.
package scoring

import (
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
	"github.com/haasonsaas/oauth-sentinel/internal/ioc"
)

type Engine struct {
	iocs *ioc.Set
}

func New(iocs *ioc.Set) *Engine { return &Engine{iocs: iocs} }

// Score mutates g.Risk and g.IocMatches in place.
func (e *Engine) Score(g *pb.Grant) {
	// 1. IOC match dominates. Don't average it with anything. MatchGrant
	// walks every indicator type (client_id, display_name, publisher
	// domain, homepage domain) so vendor credential rotation doesn't
	// silently drop detections.
	if hits := e.iocs.MatchGrant(g); len(hits) > 0 {
		now := timestamppb.Now()
		reasons := make([]string, 0, len(hits))
		for _, entry := range hits {
			g.IocMatches = append(g.IocMatches, &pb.IOCMatch{
				IocId:       entry.Id,
				Source:      "vendored",
				Description: entry.Description,
				MatchedAt:   now,
			})
			reasons = append(reasons, "matches known-bad IOC: "+entry.Id)
		}
		g.Risk = &pb.RiskScore{
			Score:   100,
			Level:   pb.RiskLevel_RISK_LEVEL_CRITICAL,
			Reasons: reasons,
		}
		return
	}

	reasons := []string{}

	// 2. The floor: highest single scope weight.
	var maxScope, scopeSum int32
	var maxScopeName string
	for _, s := range g.Scopes {
		if s.Weight > maxScope {
			maxScope = s.Weight
			maxScopeName = s.Display
		}
		scopeSum += s.Weight
	}
	score := int(maxScope)
	if maxScope >= 95 {
		reasons = append(reasons, "grants admin-level permission ("+maxScopeName+")")
	} else if maxScope >= 70 {
		reasons = append(reasons, "grants write-level access to high-impact resource ("+maxScopeName+")")
	} else if maxScope >= 30 {
		reasons = append(reasons, "grants write-level access ("+maxScopeName+")")
	}

	// 3. Breadth bump: many high-weight permissions in aggregate.
	switch {
	case scopeSum >= 400:
		score += 15
		reasons = append(reasons, "broad permission footprint (sum ≥ 400)")
	case scopeSum >= 200:
		score += 8
		reasons = append(reasons, "broad permission footprint (sum ≥ 200)")
	}

	// 4. Repository selection: "all" doubles blast radius. The synthetic
	// scope already contributed weight; we add a reason for visibility.
	for _, s := range g.Scopes {
		if s.Name == "repository_selection=all" {
			reasons = append(reasons, "scoped to all repositories in the org")
			break
		}
	}

	// 5. Publisher trust adjustments — meaningful discount for verified
	// first-party, small bump for unknown.
	if g.App != nil {
		pub := g.App.Publisher
		switch {
		case g.App.PublisherVerified:
			score -= 25
			reasons = append(reasons, "publisher '"+pub+"' is verified (Δ -25)")
		case pub == "" || pub == "unknown":
			score += 8
			reasons = append(reasons, "publisher is unknown (Δ +8)")
		default:
			score += 5
			reasons = append(reasons, "publisher '"+pub+"' is not verified (Δ +5)")
		}
	}

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}

	g.Risk = &pb.RiskScore{
		Score:   int32(score),
		Level:   levelFor(score),
		Reasons: reasons,
	}
}

func levelFor(score int) pb.RiskLevel {
	switch {
	case score >= 90:
		return pb.RiskLevel_RISK_LEVEL_CRITICAL
	case score >= 70:
		return pb.RiskLevel_RISK_LEVEL_HIGH
	case score >= 40:
		return pb.RiskLevel_RISK_LEVEL_MEDIUM
	case score >= 15:
		return pb.RiskLevel_RISK_LEVEL_LOW
	default:
		return pb.RiskLevel_RISK_LEVEL_INFO
	}
}
