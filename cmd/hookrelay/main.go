// Command hookrelay runs the reliable webhook delivery platform & DLQ console.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/muhammaddani/hookrelay/internal/api"
	"github.com/muhammaddani/hookrelay/internal/dispatcher"
	"github.com/muhammaddani/hookrelay/internal/ratelimit"
	"github.com/muhammaddani/hookrelay/internal/store"
)

func main() {
	listen := flag.String("listen", ":8090", "HTTP listen address")
	dbPath := flag.String("db", "hookrelay.db", "SQLite database file path")
	workers := flag.Int("workers", 8, "Concurrent outbound delivery workers")
	ratePerMin := flag.Int("rate-limit", 300, "Per-tenant events/minute quota")
	allowPrivate := flag.Bool("allow-private", false, "Allow loopback/private webhook destinations (dev/test only)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	st, err := store.Open(*dbPath)
	if err != nil {
		logger.Error("failed to open store", "error", err)
		os.Exit(1)
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	disp := dispatcher.New(st, dispatcher.Config{
		Workers:      *workers,
		AllowPrivate: *allowPrivate,
	}, logger)

	go disp.Run(ctx)

	lim := ratelimit.New(*ratePerMin, time.Minute)
	srv := api.NewServer(st, disp, lim, *allowPrivate)

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	logger.Info("hookrelay server listening", "addr", *listen, "workers", *workers, "allow_private", *allowPrivate)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("http server error", "error", err)
		os.Exit(1)
	}
}
