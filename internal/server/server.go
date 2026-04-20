// Package server implements the ConnectRPC ScannerService handler.
//
// One Server holds the connector registry, IOC set, scoring engine, and
// store. Handlers delegate to those collaborators — the server is glue,
// not logic.
package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
	pbconnect "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1/oauthsentinelv1connect"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors"
	"github.com/haasonsaas/oauth-sentinel/internal/ioc"
	"github.com/haasonsaas/oauth-sentinel/internal/scoring"
	"github.com/haasonsaas/oauth-sentinel/internal/store"
)

type Server struct {
	pbconnect.UnimplementedScannerServiceHandler

	Registry *connectors.Registry
	IOCs     *ioc.Set
	Scoring  *scoring.Engine
	Store    *store.Store
}

func New(reg *connectors.Registry, iocs *ioc.Set, sc *scoring.Engine, st *store.Store) *Server {
	return &Server{Registry: reg, IOCs: iocs, Scoring: sc, Store: st}
}

// --- Scan (server-streaming) -------------------------------------------------

func (s *Server) Scan(
	ctx context.Context,
	req *connect.Request[pb.ScanRequest],
	stream *connect.ServerStream[pb.ScanEvent],
) error {
	targets := s.targetConnectors(req.Msg.Providers)
	if len(targets) == 0 {
		return connect.NewError(connect.CodeFailedPrecondition,
			errors.New("no connectors configured"))
	}

	for _, c := range targets {
		if ready, detail := c.Ready(ctx); !ready {
			_ = stream.Send(&pb.ScanEvent{Event: &pb.ScanEvent_Error{
				Error: &pb.ScanError{Provider: c.Provider(), Message: "connector not ready: " + detail},
			}})
			continue
		}
		_ = stream.Send(&pb.ScanEvent{Event: &pb.ScanEvent_Progress{
			Progress: &pb.ScanProgress{Provider: c.Provider(), Stage: "scanning"},
		}})

		var grantsSeen int64
		err := c.Scan(ctx, func(g *pb.Grant) {
			s.Scoring.Score(g)
			if !req.Msg.IncludeLowRisk && g.Risk.Score < 40 && len(g.IocMatches) == 0 {
				return
			}
			if err := s.Store.UpsertGrant(ctx, g); err != nil {
				// Best-effort persistence — surface as scan error but keep streaming.
				_ = stream.Send(&pb.ScanEvent{Event: &pb.ScanEvent_Error{
					Error: &pb.ScanError{Provider: c.Provider(), Message: "persist: " + err.Error()},
				}})
				return
			}
			grantsSeen++
			_ = stream.Send(&pb.ScanEvent{Event: &pb.ScanEvent_Grant{Grant: g}})
		})
		if err != nil {
			_ = stream.Send(&pb.ScanEvent{Event: &pb.ScanEvent_Error{
				Error: &pb.ScanError{Provider: c.Provider(), Message: err.Error()},
			}})
		}
		_ = stream.Send(&pb.ScanEvent{Event: &pb.ScanEvent_Progress{
			Progress: &pb.ScanProgress{Provider: c.Provider(), Stage: "done", GrantsSeen: grantsSeen},
		}})
	}
	return nil
}

// --- ListGrants / GetGrant ---------------------------------------------------

func (s *Server) ListGrants(
	ctx context.Context,
	req *connect.Request[pb.ListGrantsRequest],
) (*connect.Response[pb.ListGrantsResponse], error) {
	grants, err := s.Store.ListGrants(ctx, store.ListGrantsOpts{
		Providers:   req.Msg.Providers,
		MinRisk:     req.Msg.MinRisk,
		OnlyWithIOC: req.Msg.OnlyWithIocs,
		PageSize:    req.Msg.PageSize,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&pb.ListGrantsResponse{Grants: grants}), nil
}

func (s *Server) GetGrant(
	ctx context.Context,
	req *connect.Request[pb.GetGrantRequest],
) (*connect.Response[pb.GetGrantResponse], error) {
	g, err := s.Store.GetGrant(ctx, req.Msg.Id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&pb.GetGrantResponse{Grant: g}), nil
}

// --- Connectors / IOCs -------------------------------------------------------

func (s *Server) ListConnectors(
	ctx context.Context,
	_ *connect.Request[pb.ListConnectorsRequest],
) (*connect.Response[pb.ListConnectorsResponse], error) {
	out := []*pb.ConnectorStatus{}
	for _, c := range s.Registry.All() {
		ready, detail := c.Ready(ctx)
		out = append(out, &pb.ConnectorStatus{
			Provider: c.Provider(),
			Mode:     c.Mode(),
			Ready:    ready,
			Detail:   detail,
		})
	}
	return connect.NewResponse(&pb.ListConnectorsResponse{Connectors: out}), nil
}

func (s *Server) ListIOCs(
	_ context.Context,
	req *connect.Request[pb.ListIOCsRequest],
) (*connect.Response[pb.ListIOCsResponse], error) {
	all := s.IOCs.All()
	if req.Msg.Provider != pb.Provider_PROVIDER_UNSPECIFIED {
		filtered := all[:0]
		for _, e := range all {
			if e.Provider == req.Msg.Provider {
				filtered = append(filtered, e)
			}
		}
		all = filtered
	}
	return connect.NewResponse(&pb.ListIOCsResponse{
		Entries:  all,
		LoadedAt: timestamppb.New(s.IOCs.LoadedAt()),
	}), nil
}

func (s *Server) RefreshIOCs(
	ctx context.Context,
	_ *connect.Request[pb.RefreshIOCsRequest],
) (*connect.Response[pb.RefreshIOCsResponse], error) {
	if err := s.IOCs.LoadVendored(); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	for _, e := range s.IOCs.All() {
		if err := s.Store.UpsertIOC(ctx, e, "vendored"); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}
	return connect.NewResponse(&pb.RefreshIOCsResponse{
		Total: int32(len(s.IOCs.All())),
	}), nil
}

// --- Revoke ------------------------------------------------------------------

func (s *Server) Revoke(
	ctx context.Context,
	req *connect.Request[pb.RevokeRequest],
) (*connect.Response[pb.RevokeResponse], error) {
	if req.Msg.GrantId == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("grant_id is required"))
	}
	if !confirmTokenMatches(req.Msg.GrantId, req.Msg.ConfirmToken) {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("confirm_token must equal first 8 chars of grant_id"))
	}

	g, err := s.Store.GetGrant(ctx, req.Msg.GrantId)
	if err != nil {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	c, ok := s.Registry.Get(g.Provider)
	if !ok {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("no connector for provider %s", g.Provider))
	}
	if err := c.Revoke(ctx, g.Id); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if err := s.Store.DeleteGrant(ctx, g.Id); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&pb.RevokeResponse{Revoked: true, Detail: "revoked and removed from store"}), nil
}

// --- WatchAudit (server-streaming) -------------------------------------------

func (s *Server) WatchAudit(
	ctx context.Context,
	req *connect.Request[pb.WatchAuditRequest],
	stream *connect.ServerStream[pb.AuditEvent],
) error {
	targets := s.targetConnectors(req.Msg.Providers)
	if len(targets) == 0 {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("no connectors configured"))
	}
	// Fan in: each connector's audit stream feeds the same send.
	// First error wins and tears down the stream.
	errs := make(chan error, len(targets))
	for _, c := range targets {
		go func(c connectors.Connector) {
			err := c.Watch(ctx, func(ev *pb.AuditEvent) {
				_ = stream.Send(ev)
			})
			if errors.Is(err, connectors.ErrWatchUnsupported) {
				err = nil
			}
			errs <- err
		}(c)
	}
	for range targets {
		if err := <-errs; err != nil {
			return err
		}
	}
	return nil
}

// --- helpers -----------------------------------------------------------------

func (s *Server) targetConnectors(filter []pb.Provider) []connectors.Connector {
	if len(filter) == 0 {
		return s.Registry.All()
	}
	out := []connectors.Connector{}
	for _, p := range filter {
		if c, ok := s.Registry.Get(p); ok {
			out = append(out, c)
		}
	}
	return out
}

// confirmTokenMatches enforces a tiny "are you sure" gate so an LLM agent
// can't accidentally revoke by guessing only the grant id. The token is
// the first 8 chars of the id — trivially obtainable by a human running
// `sentinelctl get` first, but a real obstacle to a one-shot.
func confirmTokenMatches(grantID, token string) bool {
	if len(grantID) < 8 {
		return token == grantID
	}
	return strings.EqualFold(token, grantID[:8])
}
