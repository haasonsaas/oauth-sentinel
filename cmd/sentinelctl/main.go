// sentinelctl is a thin CLI client for sentineld.
//
// Subcommands:
//
//   connectors            list configured connectors and their readiness
//   iocs                  list loaded IOC entries
//   scan                  trigger a scan; streams results until done
//   list [--with-iocs]    list grants from the store, sorted by risk
//   get <grant_id>        show one grant
//   revoke <grant_id>     revoke a grant (requires --confirm <first8>)
//
// All commands talk Connect-over-HTTP/JSON to --server (default
// http://localhost:8080).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
	pbconnect "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1/oauthsentinelv1connect"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage(os.Stderr)
		return errors.New("no command given")
	}

	root := flag.NewFlagSet("sentinelctl", flag.ContinueOnError)
	server := root.String("server", envOr("SENTINEL_SERVER", "http://localhost:8088"), "sentineld base URL")

	// We hand-parse because we want subcommands without a heavy CLI lib.
	// The first non-flag arg is the subcommand.
	if err := root.Parse(args); err != nil {
		return err
	}
	rest := root.Args()
	if len(rest) == 0 {
		usage(os.Stderr)
		return errors.New("no subcommand given")
	}
	cmd, sub := rest[0], rest[1:]

	client := pbconnect.NewScannerServiceClient(http.DefaultClient, *server, connect.WithProtoJSON())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	switch cmd {
	case "connectors":
		return doConnectors(ctx, client)
	case "iocs":
		return doIOCs(ctx, client)
	case "scan":
		return doScan(ctx, client, sub)
	case "list":
		return doList(ctx, client, sub)
	case "get":
		return doGet(ctx, client, sub)
	case "apps":
		return doApps(ctx, client, sub)
	case "revoke":
		return doRevoke(ctx, client, sub)
	case "help", "--help", "-h":
		usage(os.Stdout)
		return nil
	default:
		usage(os.Stderr)
		return fmt.Errorf("unknown command: %s", cmd)
	}
}

func doConnectors(ctx context.Context, c pbconnect.ScannerServiceClient) error {
	resp, err := c.ListConnectors(ctx, connect.NewRequest(&pb.ListConnectorsRequest{}))
	if err != nil {
		return err
	}
	for _, s := range resp.Msg.Connectors {
		fmt.Printf("%-30s mode=%-7s ready=%v  %s\n", s.Provider, s.Mode, s.Ready, s.Detail)
	}
	return nil
}

func doIOCs(ctx context.Context, c pbconnect.ScannerServiceClient) error {
	resp, err := c.ListIOCs(ctx, connect.NewRequest(&pb.ListIOCsRequest{}))
	if err != nil {
		return err
	}
	for _, e := range resp.Msg.Entries {
		fmt.Printf("[%s] %s\n  provider=%s\n  native_id=%s\n  ref=%s\n",
			e.Severity, e.Id, e.Provider, e.NativeId, e.ReferenceUrl)
	}
	return nil
}

func doScan(ctx context.Context, c pbconnect.ScannerServiceClient, _ []string) error {
	stream, err := c.Scan(ctx, connect.NewRequest(&pb.ScanRequest{IncludeLowRisk: false}))
	if err != nil {
		return err
	}
	for stream.Receive() {
		ev := stream.Msg()
		switch e := ev.Event.(type) {
		case *pb.ScanEvent_Progress:
			fmt.Printf("[%s] %s grants_seen=%d\n", e.Progress.Provider, e.Progress.Stage, e.Progress.GrantsSeen)
		case *pb.ScanEvent_Grant:
			g := e.Grant
			marker := "  "
			if len(g.IocMatches) > 0 {
				marker = "!!"
			}
			fmt.Printf("%s [%s/%s] %s -> %s (%s)\n",
				marker, g.Risk.Level, scoreStr(g.Risk.Score), g.UserEmail,
				displayApp(g.App), g.App.NativeId)
			for _, m := range g.IocMatches {
				fmt.Printf("     IOC %s: %s\n", m.IocId, m.Description)
			}
		case *pb.ScanEvent_Error:
			fmt.Printf("[%s] error: %s\n", e.Error.Provider, e.Error.Message)
		}
	}
	if err := stream.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func doList(ctx context.Context, c pbconnect.ScannerServiceClient, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	withIOCs := fs.Bool("with-iocs", false, "only show grants matching an IOC")
	min := fs.String("min-risk", "INFO", "minimum risk level (INFO|LOW|MEDIUM|HIGH|CRITICAL)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resp, err := c.ListGrants(ctx, connect.NewRequest(&pb.ListGrantsRequest{
		OnlyWithIocs: *withIOCs,
		MinRisk:      pb.RiskLevel(pb.RiskLevel_value["RISK_LEVEL_"+strings.ToUpper(*min)]),
		PageSize:     200,
	}))
	if err != nil {
		return err
	}
	for _, g := range resp.Msg.Grants {
		marker := "  "
		if len(g.IocMatches) > 0 {
			marker = "!!"
		}
		fmt.Printf("%s [%s/%s] %s -> %s\n  id=%s\n",
			marker, g.Risk.Level, scoreStr(g.Risk.Score),
			g.UserEmail, displayApp(g.App), g.Id)
	}
	return nil
}

func doGet(ctx context.Context, c pbconnect.ScannerServiceClient, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sentinelctl get <grant_id>")
	}
	resp, err := c.GetGrant(ctx, connect.NewRequest(&pb.GetGrantRequest{Id: args[0]}))
	if err != nil {
		return err
	}
	g := resp.Msg.Grant
	fmt.Printf("id:        %s\nprovider:  %s\nuser:      %s\napp:       %s (%s)\n",
		g.Id, g.Provider, g.UserEmail, displayApp(g.App), g.App.NativeId)
	if g.App != nil {
		verified := "no"
		if g.App.PublisherVerified {
			verified = "yes"
		}
		fmt.Printf("publisher: %s (verified: %s)\n", orDash(g.App.Publisher), verified)
		if g.App.HomepageUrl != "" {
			fmt.Printf("homepage:  %s\n", g.App.HomepageUrl)
		}
	}
	fmt.Printf("risk:      %s (%d)\n", g.Risk.Level, g.Risk.Score)
	fmt.Println("reasons:")
	for _, r := range g.Risk.Reasons {
		fmt.Printf("  - %s\n", r)
	}
	fmt.Println("scopes:")
	for _, s := range g.Scopes {
		fmt.Printf("  - %s (weight %d)\n", s.Display, s.Weight)
	}
	if len(g.IocMatches) > 0 {
		fmt.Println("ioc matches:")
		for _, m := range g.IocMatches {
			fmt.Printf("  - %s: %s\n", m.IocId, m.Description)
		}
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// doApps aggregates stored grants by (provider, app native_id) and prints
// an exposure report: how many places each app is installed, the highest
// risk seen, and the publisher trust state. This is the "concentration
// risk" view — apps installed in many tenants are bigger blast targets.
func doApps(ctx context.Context, c pbconnect.ScannerServiceClient, args []string) error {
	fs := flag.NewFlagSet("apps", flag.ContinueOnError)
	min := fs.String("min-risk", "INFO", "minimum risk level for the underlying grants")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resp, err := c.ListGrants(ctx, connect.NewRequest(&pb.ListGrantsRequest{
		MinRisk:  pb.RiskLevel(pb.RiskLevel_value["RISK_LEVEL_"+strings.ToUpper(*min)]),
		PageSize: 1000,
	}))
	if err != nil {
		return err
	}

	agg := map[aggKey]*aggVal{}
	for _, g := range resp.Msg.Grants {
		k := aggKey{provider: g.Provider, nativeID: g.App.NativeId}
		v, ok := agg[k]
		if !ok {
			v = &aggVal{owners: map[string]struct{}{}}
			agg[k] = v
		}
		v.displayName = displayApp(g.App)
		if g.App.Publisher != "" {
			v.publisher = g.App.Publisher
		}
		v.publisherVerified = v.publisherVerified || g.App.PublisherVerified
		v.installs++
		if g.Risk.Score > v.maxScore {
			v.maxScore = g.Risk.Score
			v.maxLevel = g.Risk.Level
		}
		v.owners[g.UserEmail] = struct{}{}
		if len(g.IocMatches) > 0 {
			v.hasIOC = true
		}
	}

	rows := make([]row, 0, len(agg))
	for k, v := range agg {
		rows = append(rows, row{k, v})
	}
	// Sort: IOC first, then by max risk score, then by install count.
	sortRows(rows)

	fmt.Printf("%-3s %-8s %-7s  %-32s %-22s %s\n", "", "MAX", "INST", "APP", "PUBLISHER", "PROVIDER")
	for _, r := range rows {
		marker := "  "
		if r.v.hasIOC {
			marker = "!!"
		}
		verifiedMark := ""
		if r.v.publisherVerified {
			verifiedMark = " ✓"
		}
		fmt.Printf("%s [%3d/%-3s] %3d×%-3d %-32s %-22s %s\n",
			marker,
			r.v.maxScore, shortLevel(r.v.maxLevel),
			r.v.installs, len(r.v.owners),
			truncate(r.v.displayName, 32),
			truncate(r.v.publisher+verifiedMark, 22),
			r.k.provider,
		)
	}
	fmt.Println()
	fmt.Printf("legend: [score/level] installs×distinct-orgs   ✓ = verified publisher   !! = matches an IOC\n")
	return nil
}

func sortRows(rows []row) {
	// IOC first, then highest score, then highest install count.
	for i := 1; i < len(rows); i++ {
		for j := i; j > 0 && rowsLess(rows[j], rows[j-1]); j-- {
			rows[j], rows[j-1] = rows[j-1], rows[j]
		}
	}
}

type row struct {
	k aggKey
	v *aggVal
}
type aggKey struct {
	provider pb.Provider
	nativeID string
}
type aggVal struct {
	displayName       string
	publisher         string
	publisherVerified bool
	installs          int
	maxScore          int32
	maxLevel          pb.RiskLevel
	owners            map[string]struct{}
	hasIOC            bool
}

func rowsLess(a, b row) bool {
	if a.v.hasIOC != b.v.hasIOC {
		return a.v.hasIOC
	}
	if a.v.maxScore != b.v.maxScore {
		return a.v.maxScore > b.v.maxScore
	}
	return a.v.installs > b.v.installs
}

func shortLevel(l pb.RiskLevel) string {
	switch l {
	case pb.RiskLevel_RISK_LEVEL_CRITICAL:
		return "CRIT"
	case pb.RiskLevel_RISK_LEVEL_HIGH:
		return "HIGH"
	case pb.RiskLevel_RISK_LEVEL_MEDIUM:
		return "MED"
	case pb.RiskLevel_RISK_LEVEL_LOW:
		return "LOW"
	default:
		return "INFO"
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}

func doRevoke(ctx context.Context, c pbconnect.ScannerServiceClient, args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	confirm := fs.String("confirm", "", "first 8 chars of grant id (safety gate)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: sentinelctl revoke <grant_id> --confirm <first8>")
	}
	id := fs.Arg(0)
	resp, err := c.Revoke(ctx, connect.NewRequest(&pb.RevokeRequest{
		GrantId: id, ConfirmToken: *confirm,
	}))
	if err != nil {
		return err
	}
	fmt.Printf("revoked=%v %s\n", resp.Msg.Revoked, resp.Msg.Detail)
	return nil
}

// --- helpers -----------------------------------------------------------------

func displayApp(a *pb.App) string {
	if a == nil {
		return "(unknown app)"
	}
	if a.DisplayName != "" {
		return a.DisplayName
	}
	return a.NativeId
}

func scoreStr(s int32) string { return fmt.Sprintf("%d", s) }

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `sentinelctl — control plane for sentineld

Usage:
  sentinelctl [--server URL] <command> [args]

Commands:
  connectors            list configured connectors and readiness
  iocs                  list loaded IOC entries
  scan                  trigger a scan and stream results
  list [--with-iocs] [--min-risk LEVEL]
                        list stored grants
  get <grant_id>        show one grant in detail
  revoke <grant_id> --confirm <first8>
                        revoke a grant via its connector
`)
}
