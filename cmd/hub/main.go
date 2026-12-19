package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"server-hub/internal/common"
	"server-hub/internal/hub"
)

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
	dataDir := flag.String("data-dir", "/var/lib/server-hub-hub", "Directory for SQLite DB and bootstrap secret")
	notifydURL := flag.String("notifyd-url", os.Getenv("NOTIFYD_URL"), "Cloud Server B notifyd endpoint (POST /api/v1/notify)")
	notifydToken := flag.String("notifyd-token", os.Getenv("NOTIFYD_TOKEN"), "Bearer token for notifyd")
	terminalURL := flag.String("terminal-url", "", "Standalone trusted web-terminal origin URL (e.g. https://ssh.example.com)")
	allowedOriginsRaw := flag.String("allowed-origins", "", "Comma-separated extra allowed Dashboard WebSocket Origin headers")
	allowedTermOriginsRaw := flag.String("allowed-terminal-origins", "", "Comma-separated extra allowed trusted web-terminal Origins for /api/relay/*")
	devInsecureCookies := flag.Bool("dev-insecure-cookies", false, "Allow HTTP session cookies (local dev only)")
	allowLoopbackNotify := flag.Bool("allow-loopback-notify", false, "Allow notifyd URL on loopback (local dev only)")
	allowDirectLoopback := flag.Bool("allow-direct-tcp-loopback", false, "Allow direct_tcp relay to loopback IPs (local dev/testing only)")
	allowDirectPrivate := flag.Bool("allow-direct-tcp-private", false, "Allow direct_tcp relay to RFC1918 private IPs (Tailscale/LAN only)")
	offlineThreshold := flag.Duration("offline-threshold", 30*time.Second, "Duration before disconnected node triggers offline alert")
	devStaticDir := flag.String("dev-static-dir", "", "Optional override directory for web-dashboard static files")
	flag.Parse()

	var origins []string
	for _, o := range strings.Split(*allowedOriginsRaw, ",") {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}
	var termOrigins []string
	for _, o := range strings.Split(*allowedTermOriginsRaw, ",") {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			termOrigins = append(termOrigins, trimmed)
		}
	}

	srv, err := hub.NewServer(hub.ServerConfig{
		DataDir:                *dataDir,
		TerminalURL:            *terminalURL,
		AllowedOrigins:         origins,
		AllowedTerminalOrigins: termOrigins,
		DevInsecureCookies:     *devInsecureCookies,
		DevStaticDir:           *devStaticDir,
		NotifydURL:             *notifydURL,
		NotifydToken:           *notifydToken,
		AllowLoopbackNotify:    *allowLoopbackNotify,
		DirectTCPSSRFPolicy: common.SSRFPolicy{
			AllowLoopback: *allowDirectLoopback,
			AllowPrivate:  *allowDirectPrivate,
		},
		OfflineAfter: *offlineThreshold,
	})
	if err != nil {
		log.Fatalf("init hub server: %v", err)
	}
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.AlertEngine().Run(ctx)
	go srv.History().Run(ctx)

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("server-hub listening on %s (data_dir=%s)", *listenAddr, *dataDir)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		log.Fatalf("hub HTTP error: %v", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}
}
