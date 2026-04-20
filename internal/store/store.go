// Package store wraps pgx with the small set of operations the server needs.
//
// We use raw SQL behind a tight Go API because the surface is small (four
// tables, a dozen queries) and sqlc's codegen overhead is not yet earning
// its keep. When the surface grows past ~30 queries, swap to sqlc — the
// raw queries here are already in sqlc-shape (named params, single result
// shapes) so the migration is mechanical.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
)

type Store struct {
	pool *pgxpool.Pool
}

func New(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("pgxpool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

// --- apps + grants -----------------------------------------------------------

func (s *Store) UpsertGrant(ctx context.Context, g *pb.Grant) error {
	if g.App == nil {
		return errors.New("grant.app is required")
	}

	// Marshal nil slices as [] not null; jsonb_array_length errors on null.
	scopesJSON, err := jsonArray(g.Scopes)
	if err != nil {
		return fmt.Errorf("marshal scopes: %w", err)
	}
	reasonsJSON, err := jsonArray(reasonsOf(g))
	if err != nil {
		return fmt.Errorf("marshal reasons: %w", err)
	}
	matchesJSON, err := jsonArray(g.IocMatches)
	if err != nil {
		return fmt.Errorf("marshal matches: %w", err)
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, `
		INSERT INTO apps (provider, native_id, display_name, publisher, publisher_verified, homepage_url, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, NOW())
		ON CONFLICT (provider, native_id) DO UPDATE SET
			display_name = EXCLUDED.display_name,
			publisher = EXCLUDED.publisher,
			publisher_verified = EXCLUDED.publisher_verified,
			homepage_url = EXCLUDED.homepage_url,
			last_seen_at = NOW()
	`,
		g.Provider.String(), g.App.NativeId, g.App.DisplayName, g.App.Publisher,
		g.App.PublisherVerified, g.App.HomepageUrl,
	)
	if err != nil {
		return fmt.Errorf("upsert app: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO grants (
			id, provider, app_native_id, user_email, user_id,
			scopes_json, granted_at, last_used_at,
			risk_score, risk_level, risk_reasons, ioc_matches, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW())
		ON CONFLICT (id) DO UPDATE SET
			scopes_json = EXCLUDED.scopes_json,
			last_used_at = EXCLUDED.last_used_at,
			risk_score = EXCLUDED.risk_score,
			risk_level = EXCLUDED.risk_level,
			risk_reasons = EXCLUDED.risk_reasons,
			ioc_matches = EXCLUDED.ioc_matches,
			updated_at = NOW()
	`,
		g.Id, g.Provider.String(), g.App.NativeId, g.UserEmail, g.UserId,
		scopesJSON, tsOrNil(g.GrantedAt), tsOrNil(g.LastUsedAt),
		riskScoreOf(g), riskLevelOf(g), reasonsJSON, matchesJSON,
	)
	if err != nil {
		return fmt.Errorf("upsert grant: %w", err)
	}

	return tx.Commit(ctx)
}

type ListGrantsOpts struct {
	Providers   []pb.Provider
	MinRisk     pb.RiskLevel
	OnlyWithIOC bool
	PageSize    int32
	Offset      int32
}

// grantSelect is the canonical SELECT clause used by both ListGrants and
// GetGrant. We LEFT JOIN apps so publisher metadata flows back into the
// Grant, otherwise the CLI loses the verified/publisher signal between
// scan time and read time.
const grantSelect = `
	SELECT g.id, g.provider, g.app_native_id, g.user_email, g.user_id,
		g.scopes_json, g.granted_at, g.last_used_at,
		g.risk_score, g.risk_level, g.risk_reasons, g.ioc_matches,
		COALESCE(a.display_name, ''),
		COALESCE(a.publisher, ''),
		COALESCE(a.publisher_verified, FALSE),
		COALESCE(a.homepage_url, '')
	FROM grants g
	LEFT JOIN apps a ON a.provider = g.provider AND a.native_id = g.app_native_id`

func (s *Store) ListGrants(ctx context.Context, o ListGrantsOpts) ([]*pb.Grant, error) {
	if o.PageSize <= 0 {
		o.PageSize = 50
	}
	minScore := minScoreFor(o.MinRisk)

	args := []any{minScore, o.PageSize, o.Offset}
	q := grantSelect + ` WHERE g.risk_score >= $1`
	if len(o.Providers) > 0 {
		ps := make([]string, 0, len(o.Providers))
		for _, p := range o.Providers {
			ps = append(ps, p.String())
		}
		args = append(args, ps)
		q += fmt.Sprintf(" AND g.provider = ANY($%d::TEXT[])", len(args))
	}
	if o.OnlyWithIOC {
		q += " AND jsonb_array_length(g.ioc_matches) > 0"
	}
	q += " ORDER BY g.risk_score DESC, g.updated_at DESC LIMIT $2 OFFSET $3"

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query grants: %w", err)
	}
	defer rows.Close()
	return scanGrants(rows, s, ctx)
}

func (s *Store) GetGrant(ctx context.Context, id string) (*pb.Grant, error) {
	rows, err := s.pool.Query(ctx, grantSelect+` WHERE g.id = $1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	gs, err := scanGrants(rows, s, ctx)
	if err != nil {
		return nil, err
	}
	if len(gs) == 0 {
		return nil, ErrNotFound
	}
	return gs[0], nil
}

func (s *Store) DeleteGrant(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM grants WHERE id = $1`, id)
	return err
}

// --- IOCs --------------------------------------------------------------------

func (s *Store) UpsertIOC(ctx context.Context, e *pb.IOCEntry, source string) error {
	tagsJSON, err := jsonArray(e.Tags)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO ioc_entries (id, provider, native_id, description, reference_url, severity, tags, source, first_seen)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (id) DO UPDATE SET
			provider = EXCLUDED.provider,
			native_id = EXCLUDED.native_id,
			description = EXCLUDED.description,
			reference_url = EXCLUDED.reference_url,
			severity = EXCLUDED.severity,
			tags = EXCLUDED.tags,
			source = EXCLUDED.source
	`,
		e.Id, e.Provider.String(), e.NativeId, e.Description, e.ReferenceUrl,
		e.Severity, tagsJSON, source, tsOrNil(e.FirstSeen),
	)
	return err
}

func (s *Store) ListIOCs(ctx context.Context, provider pb.Provider) ([]*pb.IOCEntry, error) {
	q := `SELECT id, provider, native_id, description, reference_url, severity, tags, first_seen, added_at
		FROM ioc_entries`
	args := []any{}
	if provider != pb.Provider_PROVIDER_UNSPECIFIED {
		q += " WHERE provider = $1"
		args = append(args, provider.String())
	}
	q += " ORDER BY added_at DESC"

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*pb.IOCEntry
	for rows.Next() {
		var (
			id, provStr, nativeID, desc, ref, sev string
			tagsRaw                                []byte
			firstSeen, addedAt                     *time.Time
		)
		if err := rows.Scan(&id, &provStr, &nativeID, &desc, &ref, &sev, &tagsRaw, &firstSeen, &addedAt); err != nil {
			return nil, err
		}
		var tags []string
		_ = json.Unmarshal(tagsRaw, &tags)
		out = append(out, &pb.IOCEntry{
			Id:           id,
			Provider:     pb.Provider(pb.Provider_value[provStr]),
			NativeId:     nativeID,
			Description:  desc,
			ReferenceUrl: ref,
			Severity:     sev,
			Tags:         tags,
			FirstSeen:    timestampOrNil(firstSeen),
			AddedAt:      timestampOrNil(addedAt),
		})
	}
	return out, rows.Err()
}

// --- helpers -----------------------------------------------------------------

var ErrNotFound = errors.New("not found")

// jsonArray marshals v but returns "[]" rather than "null" for nil slices.
// This matters for columns we later query with jsonb_array_length, which
// errors on scalar null.
func jsonArray(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return []byte("[]"), nil
	}
	return raw, nil
}

func tsOrNil(t *timestamppb.Timestamp) any {
	if t == nil || !t.IsValid() {
		return nil
	}
	tt := t.AsTime()
	if tt.IsZero() {
		return nil
	}
	return tt
}

func timestampOrNil(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func reasonsOf(g *pb.Grant) []string {
	if g.Risk == nil {
		return nil
	}
	return g.Risk.Reasons
}

func riskScoreOf(g *pb.Grant) int32 {
	if g.Risk == nil {
		return 0
	}
	return g.Risk.Score
}

func riskLevelOf(g *pb.Grant) string {
	if g.Risk == nil {
		return pb.RiskLevel_RISK_LEVEL_UNSPECIFIED.String()
	}
	return g.Risk.Level.String()
}

func minScoreFor(level pb.RiskLevel) int32 {
	switch level {
	case pb.RiskLevel_RISK_LEVEL_CRITICAL:
		return 90
	case pb.RiskLevel_RISK_LEVEL_HIGH:
		return 70
	case pb.RiskLevel_RISK_LEVEL_MEDIUM:
		return 40
	case pb.RiskLevel_RISK_LEVEL_LOW:
		return 15
	default:
		return 0
	}
}

func scanGrants(rows pgx.Rows, _ *Store, _ context.Context) ([]*pb.Grant, error) {
	var out []*pb.Grant
	for rows.Next() {
		var (
			id, provStr, appNative, email, userID, riskLevel string
			scopesRaw, reasonsRaw, matchesRaw                []byte
			grantedAt, lastUsedAt                            *time.Time
			riskScore                                        int32
			displayName, publisher, homepageURL              string
			publisherVerified                                bool
		)
		if err := rows.Scan(&id, &provStr, &appNative, &email, &userID,
			&scopesRaw, &grantedAt, &lastUsedAt,
			&riskScore, &riskLevel, &reasonsRaw, &matchesRaw,
			&displayName, &publisher, &publisherVerified, &homepageURL); err != nil {
			return nil, err
		}
		var scopes []*pb.Scope
		_ = json.Unmarshal(scopesRaw, &scopes)
		var reasons []string
		_ = json.Unmarshal(reasonsRaw, &reasons)
		var matches []*pb.IOCMatch
		_ = json.Unmarshal(matchesRaw, &matches)

		prov := pb.Provider(pb.Provider_value[provStr])
		out = append(out, &pb.Grant{
			Id:       id,
			Provider: prov,
			App: &pb.App{
				Provider:          prov,
				NativeId:          appNative,
				DisplayName:       displayName,
				Publisher:         publisher,
				PublisherVerified: publisherVerified,
				HomepageUrl:       homepageURL,
			},
			UserEmail:  email,
			UserId:     userID,
			Scopes:     scopes,
			GrantedAt:  timestampOrNil(grantedAt),
			LastUsedAt: timestampOrNil(lastUsedAt),
			Risk: &pb.RiskScore{
				Score:   riskScore,
				Level:   pb.RiskLevel(pb.RiskLevel_value[riskLevel]),
				Reasons: reasons,
			},
			IocMatches: matches,
		})
	}
	return out, rows.Err()
}
