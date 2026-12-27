// Command hookrelay runs the reliable webhook delivery platform & DLQ console.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/muhammaddani/hookrelay/internal/api"
	"github.com/muhammaddani/hookrelay/internal/dispatcher"
	"github.com/muhammaddani/hookrelay/internal/ratelimit"
	"github.com/muhammaddani/hookrelay/internal/store"
)

const (
	adminTokenEnv      = "HOOKRELAY_ADMIN_TOKEN"
	encryptionKeyEnv   = "HOOKRELAY_ENCRYPTION_KEY"
	minAdminTokenBytes = 16
)

func main() {
	os.Exit(run())
}

func run() int {
	listen := flag.String("listen", "127.0.0.1:8090", "HTTP listen address")
	dbPath := flag.String("db", "hookrelay.db", "SQLite database file path")
	workers := flag.Int("workers", 8, "Concurrent outbound delivery workers")
	ratePerMin := flag.Int("rate-limit", 300, "Per-tenant events/minute quota")
	allowPrivate := flag.Bool("allow-private", false, "Allow loopback/private webhook destinations (dev/test only)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	adminToken, generated, err := resolveAdminToken(*listen, os.Getenv(adminTokenEnv))
	if err != nil {
		logger.Error("refusing to start", "error", err)
		return 1
	}

	key, err := parseEncryptionKey(os.Getenv(encryptionKeyEnv))
	if err != nil {
		logger.Error("refusing to start", "error", err)
		return 1
	}

	st, err := store.Open(*dbPath, key)
	if err != nil {
		logger.Error("failed to open store", "error", err)
		return 1
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Bind before dispatching, so a failed start never claims deliveries.
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Error("failed to listen", "error", err)
		return 1
	}

	disp := dispatcher.New(st, dispatcher.Config{
		Workers:      *workers,
		AllowPrivate: *allowPrivate,
	}, logger)
	dispatcherDone := make(chan struct{})
	go func() {
		defer close(dispatcherDone)
		disp.Run(ctx)
	}()

	lim := ratelimit.New(*ratePerMin, time.Minute)
	httpSrv := &http.Server{
		Handler:           api.NewServer(st, disp, lim, *allowPrivate, adminToken),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.Serve(ln) }()

	logger.Info("hookrelay server listening", "addr", ln.Addr().String(), "workers", *workers, "allow_private", *allowPrivate)
	if generated {
		// Kept out of the structured log on stdout, which is often shipped elsewhere.
		fmt.Fprintf(os.Stderr, "%s is not set. Admin token for this run: %s\n", adminTokenEnv, adminToken)
	}

	exitCode := 0
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		logger.Error("http server error", "error", err)
		exitCode = 1
		stop()
	}

	logger.Info("shutting down, waiting for in-flight deliveries")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	<-dispatcherDone
	return exitCode
}

// parseEncryptionKey decodes the key that protects endpoint secrets in the database. It is never
// generated here: a key that is lost with the process would make the stored secrets unreadable.
func parseEncryptionKey(configured string) ([]byte, error) {
	configured = strings.TrimSpace(configured)
	if configured == "" {
		return nil, fmt.Errorf("set %s to %d random bytes in hex (openssl rand -hex %d) and keep a copy", encryptionKeyEnv, store.KeySize, store.KeySize)
	}
	key, err := hex.DecodeString(configured)
	if err != nil || len(key) != store.KeySize {
		return nil, fmt.Errorf("%s must be exactly %d hex characters", encryptionKeyEnv, store.KeySize*2)
	}
	return key, nil
}

// resolveAdminToken returns the configured admin token. On loopback it generates one when none is
// configured. An address reachable from the network requires an explicit token.
func resolveAdminToken(listen, configured string) (token string, generated bool, err error) {
	token = strings.TrimSpace(configured)
	if token != "" {
		if len(token) < minAdminTokenBytes {
			return "", false, fmt.Errorf("%s must be at least %d characters", adminTokenEnv, minAdminTokenBytes)
		}
		return token, false, nil
	}
	if !isLoopback(listen) {
		return "", false, fmt.Errorf("%s is reachable from the network: set %s", listen, adminTokenEnv)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", false, errors.New("could not generate an admin token")
	}
	return hex.EncodeToString(b), true, nil
}

func isLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
