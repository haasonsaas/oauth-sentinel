// Package ioc loads compromised-app indicators from vendored JSON files
// (and, later, remote feed URLs). Matching is provider-scoped: the same
// native_id can be benign in one provider and malicious in another.
package ioc

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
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
	Version   string         `json:"version"`
	Source    string         `json:"source"`
	Entries   []entryShape   `json:"entries"`
}

type entryShape struct {
	ID           string    `json:"id"`
	Provider     string    `json:"provider"`
	NativeID     string    `json:"native_id"`
	Description  string    `json:"description"`
	ReferenceURL string    `json:"reference_url"`
	Severity     string    `json:"severity"`
	Tags         []string  `json:"tags"`
	FirstSeen    time.Time `json:"first_seen"`
}

// Set is a thread-safe collection of IOC entries indexed for fast
// (provider, native_id) lookup during scoring.
type Set struct {
	mu      sync.RWMutex
	byKey   map[key]*pb.IOCEntry
	all     []*pb.IOCEntry
	loadedAt time.Time
}

type key struct {
	provider pb.Provider
	nativeID string
}

func NewSet() *Set {
	return &Set{byKey: map[key]*pb.IOCEntry{}}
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
		entry := &pb.IOCEntry{
			Id:           e.ID,
			Provider:     prov,
			NativeId:     e.NativeID,
			Description:  e.Description,
			ReferenceUrl: e.ReferenceURL,
			Severity:     e.Severity,
			Tags:         e.Tags,
			FirstSeen:    timestamppb.New(e.FirstSeen),
			AddedAt:      timestamppb.Now(),
		}
		k := key{provider: prov, nativeID: e.NativeID}
		if _, existed := s.byKey[k]; !existed {
			s.all = append(s.all, entry)
		} else {
			// Replace in s.all
			for i, x := range s.all {
				if x.Id == entry.Id {
					s.all[i] = entry
					break
				}
			}
		}
		s.byKey[k] = entry
		_ = source // currently unused in entry; reserved for future feed origin tracking
	}
	return nil
}

// Match returns the IOC entry for (provider, native_id) if it's flagged.
func (s *Set) Match(provider pb.Provider, nativeID string) (*pb.IOCEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.byKey[key{provider: provider, nativeID: nativeID}]
	return e, ok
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
