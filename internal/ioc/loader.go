// Package ioc loads compromised-app indicators from vendored JSON files
// (and, later, remote feed URLs). Matching is provider-scoped: the same
// native_id can be benign in one provider and malicious in another.
//
// An indicator carries an IndicatorType that says which App field it
// should be compared against — client_id, display_name, publisher domain,
// or homepage domain. A single incident normally produces several entries
// with the same tag (e.g. "vercel-incident") but different indicator
// types, so one vendor's credential rotation doesn't silently break
// detection.
package ioc

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
)

//go:embed all:data
var vendored embed.FS

// fileShape is the JSON wire format of vendored feeds. We deliberately
// model this without proto since hand-edited JSON is friendlier than
// the protojson encoding (no `@type` discriminators, etc.).
type fileShape struct {
	Version string       `json:"version"`
	Source  string       `json:"source"`
	Entries []entryShape `json:"entries"`
}

type entryShape struct {
	ID            string    `json:"id"`
	Provider      string    `json:"provider"`
	IndicatorType string    `json:"indicator_type"`
	NativeID      string    `json:"native_id"`
	Description   string    `json:"description"`
	ReferenceURL  string    `json:"reference_url"`
	Severity      string    `json:"severity"`
	Tags          []string  `json:"tags"`
	FirstSeen     time.Time `json:"first_seen"`
}

// Set is a thread-safe collection of IOC entries indexed by (provider,
// indicator_type, normalised_value) for fast matching during scoring.
type Set struct {
	mu sync.RWMutex
	// byID is the canonical store keyed by entry id — used for dedup and
	// for All().
	byID map[string]*pb.IOCEntry
	// Per-type indexes. Keys are always lowercased. Domain indexes store
	// the full indicator domain; MatchGrant applies the suffix rule.
	clientIDIdx   map[idxKey]*pb.IOCEntry
	displayIdx    map[idxKey]*pb.IOCEntry
	publisherIdx  map[idxKey]*pb.IOCEntry
	homepageIdx   map[idxKey]*pb.IOCEntry
	all           []*pb.IOCEntry
	loadedAt      time.Time
}

type idxKey struct {
	provider pb.Provider
	value    string
}

func NewSet() *Set {
	return &Set{
		byID:         map[string]*pb.IOCEntry{},
		clientIDIdx:  map[idxKey]*pb.IOCEntry{},
		displayIdx:   map[idxKey]*pb.IOCEntry{},
		publisherIdx: map[idxKey]*pb.IOCEntry{},
		homepageIdx:  map[idxKey]*pb.IOCEntry{},
	}
}

// LoadVendored reads the embedded data/*.json files into the set.
// Safe to call multiple times — entries are merged by id.
func (s *Set) LoadVendored() error {
	files, err := fs.ReadDir(vendored, "data")
	if err != nil {
		return fmt.Errorf("read vendored dir: %w", err)
	}
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		raw, err := vendored.ReadFile(path.Join("data", f.Name()))
		if err != nil {
			return fmt.Errorf("read %s: %w", f.Name(), err)
		}
		if err := s.loadJSON(raw, "vendored"); err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
	}
	s.mu.Lock()
	s.loadedAt = time.Now()
	s.mu.Unlock()
	return nil
}

func (s *Set) loadJSON(raw []byte, source string) error {
	var f fileShape
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range f.Entries {
		prov := pb.Provider(pb.Provider_value[e.Provider])
		if prov == pb.Provider_PROVIDER_UNSPECIFIED {
			return fmt.Errorf("unknown provider %q in entry %s", e.Provider, e.ID)
		}
		// Default indicator_type to CLIENT_ID when omitted so existing
		// feeds keep working.
		itype := pb.IndicatorType_INDICATOR_TYPE_CLIENT_ID
		if e.IndicatorType != "" {
			parsed, ok := pb.IndicatorType_value[e.IndicatorType]
			if !ok || pb.IndicatorType(parsed) == pb.IndicatorType_INDICATOR_TYPE_UNSPECIFIED {
				return fmt.Errorf("unknown indicator_type %q in entry %s", e.IndicatorType, e.ID)
			}
			itype = pb.IndicatorType(parsed)
		}
		if strings.TrimSpace(e.NativeID) == "" {
			return fmt.Errorf("entry %s has empty native_id", e.ID)
		}

		entry := &pb.IOCEntry{
			Id:            e.ID,
			Provider:      prov,
			IndicatorType: itype,
			NativeId:      e.NativeID,
			Description:   e.Description,
			ReferenceUrl:  e.ReferenceURL,
			Severity:      e.Severity,
			Tags:          e.Tags,
			FirstSeen:     timestamppb.New(e.FirstSeen),
			AddedAt:       timestamppb.Now(),
		}

		if prev, existed := s.byID[e.ID]; existed {
			// Remove the prior row from whichever index it lived in
			// before we re-file it under (possibly new) coordinates.
			s.unindexLocked(prev)
			for i, x := range s.all {
				if x.Id == e.ID {
					s.all[i] = entry
					break
				}
			}
		} else {
			s.all = append(s.all, entry)
		}
		s.byID[e.ID] = entry
		s.indexLocked(entry)
		_ = source // reserved for future feed-origin tracking
	}
	return nil
}

func (s *Set) indexLocked(e *pb.IOCEntry) {
	key := idxKey{provider: e.Provider, value: strings.ToLower(e.NativeId)}
	switch e.IndicatorType {
	case pb.IndicatorType_INDICATOR_TYPE_CLIENT_ID:
		// Client IDs are case-sensitive on Google but lowercased keys
		// are still unique; we compare case-insensitively on lookup.
		s.clientIDIdx[key] = e
	case pb.IndicatorType_INDICATOR_TYPE_DISPLAY_NAME:
		s.displayIdx[key] = e
	case pb.IndicatorType_INDICATOR_TYPE_PUBLISHER_DOMAIN:
		s.publisherIdx[key] = e
	case pb.IndicatorType_INDICATOR_TYPE_HOMEPAGE_DOMAIN:
		s.homepageIdx[key] = e
	}
}

func (s *Set) unindexLocked(e *pb.IOCEntry) {
	key := idxKey{provider: e.Provider, value: strings.ToLower(e.NativeId)}
	switch e.IndicatorType {
	case pb.IndicatorType_INDICATOR_TYPE_CLIENT_ID:
		delete(s.clientIDIdx, key)
	case pb.IndicatorType_INDICATOR_TYPE_DISPLAY_NAME:
		delete(s.displayIdx, key)
	case pb.IndicatorType_INDICATOR_TYPE_PUBLISHER_DOMAIN:
		delete(s.publisherIdx, key)
	case pb.IndicatorType_INDICATOR_TYPE_HOMEPAGE_DOMAIN:
		delete(s.homepageIdx, key)
	}
}

// Match is the legacy client_id-only lookup. Kept so callers that only
// have a native_id (e.g. audit log event correlation) keep working.
func (s *Set) Match(provider pb.Provider, nativeID string) (*pb.IOCEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.clientIDIdx[idxKey{provider: provider, value: strings.ToLower(nativeID)}]
	return e, ok
}

// MatchGrant returns every IOC entry that fires on the given grant,
// checking each indicator type against the appropriate App field. The
// result is ordered so client_id matches come first (strongest signal),
// then display_name, publisher_domain, homepage_domain.
func (s *Set) MatchGrant(g *pb.Grant) []*pb.IOCEntry {
	if g == nil || g.App == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := []*pb.IOCEntry{}
	prov := g.Provider

	if e, ok := s.clientIDIdx[idxKey{provider: prov, value: strings.ToLower(g.App.NativeId)}]; ok {
		out = append(out, e)
	}
	if dn := strings.TrimSpace(g.App.DisplayName); dn != "" {
		if e, ok := s.displayIdx[idxKey{provider: prov, value: strings.ToLower(dn)}]; ok {
			out = append(out, e)
		}
	}
	if pub := hostOnly(g.App.Publisher); pub != "" {
		for _, e := range s.publisherIdx {
			if e.Provider != prov {
				continue
			}
			if domainMatches(strings.ToLower(e.NativeId), pub) {
				out = append(out, e)
			}
		}
	}
	if host := hostOnly(g.App.HomepageUrl); host != "" {
		for _, e := range s.homepageIdx {
			if e.Provider != prov {
				continue
			}
			if domainMatches(strings.ToLower(e.NativeId), host) {
				out = append(out, e)
			}
		}
	}
	return out
}

// hostOnly extracts a lowercased host from a URL or bare domain. Strips
// any "https://" scheme, path, port, and trailing dot. Returns "" when
// the input has nothing resembling a host.
func hostOnly(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// If it doesn't parse as a URL, fall back to treating it as a bare
	// domain — the Google App.Publisher field is often exactly that.
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(s)
}

// domainMatches reports whether candidate equals indicator or is a
// sub-domain of it. "context.inc" matches "context.inc" and
// "app.context.inc" but not "evilcontext.inc" or "contextinc.com".
func domainMatches(indicator, candidate string) bool {
	if indicator == "" || candidate == "" {
		return false
	}
	if indicator == candidate {
		return true
	}
	return strings.HasSuffix(candidate, "."+indicator)
}

// All returns a snapshot of every entry. Caller must not mutate.
func (s *Set) All() []*pb.IOCEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*pb.IOCEntry, len(s.all))
	copy(out, s.all)
	return out
}

func (s *Set) LoadedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadedAt
}
