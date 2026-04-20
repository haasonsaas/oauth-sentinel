// sentineld is the OAuth Sentinel daemon: ConnectRPC server +
// connector registry + IOC engine.
//
// Configuration is via environment variables so the same binary works
// from a shell, docker compose, and Kubernetes without conditionals:
//
//   DATABASE_URL                  postgres://user:pass@host:port/db?sslmode=...
//   LISTEN_ADDR                   default :8088
//
//   GOOGLE_ADMIN_EMAIL            super-admin to impersonate (required for real mode)
//   GOOGLE_CREDENTIALS_PATH       path to service-account JSON key
//   GOOGLE_CUSTOMER_ID            default "my_customer"
//   FIXTURE_GOOGLE_PATH           dev-only fallback when no Google creds are set
//
//   GITHUB_TOKEN                  PAT or fine-grained token with admin:org
//   GITHUB_ORGS                   comma-separated org logins to scan
//   FIXTURE_GITHUB_PATH           dev-only fallback when no GitHub token is set
//
//   SLACK_TOKEN                   workspace-admin user token (xoxp-...)
//   SLACK_TEAM_IDS                comma-separated; empty = all teams admin can see
//   FIXTURE_SLACK_PATH            dev-only fallback when no Slack token is set
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	pb "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1"
	pbconnect "github.com/haasonsaas/oauth-sentinel/gen/oauthsentinel/v1/oauthsentinelv1connect"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors/fixture"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors/github"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors/google"
	"github.com/haasonsaas/oauth-sentinel/internal/connectors/slack"
	"github.com/haasonsaas/oauth-sentinel/internal/ioc"
	"github.com/haasonsaas/oauth-sentinel/internal/scoring"
	"github.com/haasonsaas/oauth-sentinel/internal/server"
	"github.com/haasonsaas/oauth-sentinel/internal/store"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("sentineld: %v", err)
	}
}

func run() error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	dsn := getenv("DATABASE_URL", "postgres://sentinel:sentinel@localhost:54330/sentinel?sslmode=disable")
	listenAddr := getenv("LISTEN_ADDR", ":8088")

	st, err := store.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer st.Close()

	iocs := ioc.NewSet()
	if err := iocs.LoadVendored(); err != nil {
		return err
	}
	for _, e := range iocs.All() {
		if err := st.UpsertIOC(ctx, e, "vendored"); err != nil {
			return err
		}
	}
	log.Printf("loaded %d vendored IOC entries", len(iocs.All()))

	registry, err := buildRegistry()
	if err != nil {
		return err
	}
	for _, c := range registry.All() {
		ready, detail := c.Ready(ctx)
		log.Printf("connector provider=%s mode=%s ready=%v detail=%q",
			c.Provider(), c.Mode(), ready, detail)
	}

	srv := server.New(registry, iocs, scoring.New(iocs), st)

	mux := http.NewServeMux()
	path, handler := pbconnect.NewScannerServiceHandler(srv)
	mux.Handle(path, handler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           h2c.NewHandler(mux, &http2.Server{}),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("sentineld listening on %s (ConnectRPC + h2c)", listenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server error: %v", err)
			cancel()
		}
	}()

	<-ctx.Done()
	log.Print("shutting down")
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	return httpSrv.Shutdown(shutCtx)
}

func buildRegistry() (*connectors.Registry, error) {
	r := connectors.NewRegistry()

	// --- Google ---
	switch {
	case os.Getenv("GOOGLE_CREDENTIALS_PATH") != "" && os.Getenv("GOOGLE_ADMIN_EMAIL") != "":
		r.Register(google.New(google.Config{
			CustomerID:      getenv("GOOGLE_CUSTOMER_ID", "my_customer"),
			AdminEmail:      os.Getenv("GOOGLE_ADMIN_EMAIL"),
			CredentialsPath: os.Getenv("GOOGLE_CREDENTIALS_PATH"),
			Domain:          os.Getenv("GOOGLE_DOMAIN"),
		}))
	case os.Getenv("FIXTURE_GOOGLE_PATH") != "":
		r.Register(fixture.New(pb.Provider_PROVIDER_GOOGLE_WORKSPACE, os.Getenv("FIXTURE_GOOGLE_PATH")))
	}

	// --- GitHub ---
	switch {
	case os.Getenv("GITHUB_TOKEN") != "" && os.Getenv("GITHUB_ORGS") != "":
		r.Register(github.New(github.Config{
			Token:      os.Getenv("GITHUB_TOKEN"),
			Orgs:       splitCSV(os.Getenv("GITHUB_ORGS")),
			Enterprise: os.Getenv("GITHUB_ENTERPRISE"),
		}))
	case os.Getenv("FIXTURE_GITHUB_PATH") != "":
		r.Register(fixture.New(pb.Provider_PROVIDER_GITHUB, os.Getenv("FIXTURE_GITHUB_PATH")))
	}

	// --- Slack ---
	switch {
	case os.Getenv("SLACK_TOKEN") != "":
		r.Register(slack.New(slack.Config{
			Token:   os.Getenv("SLACK_TOKEN"),
			TeamIDs: splitCSV(os.Getenv("SLACK_TEAM_IDS")),
		}))
	case os.Getenv("FIXTURE_SLACK_PATH") != "":
		r.Register(fixture.New(pb.Provider_PROVIDER_SLACK, os.Getenv("FIXTURE_SLACK_PATH")))
	}

	if len(r.All()) == 0 {
		return r, errors.New("no connectors configured (set credentials or FIXTURE_*_PATH for at least one provider)")
	}
	return r, nil
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func getenv(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

// Compile-time check that Server satisfies the generated handler interface.
var _ pbconnect.ScannerServiceHandler = (*server.Server)(nil)

// silence unused import warning for connect when handlers happen not to
// reference it directly in a build configuration.
var _ = connect.NewResponse[pb.RevokeResponse]
