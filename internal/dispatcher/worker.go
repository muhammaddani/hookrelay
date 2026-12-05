// Package dispatcher runs a concurrent worker pool delivering HMAC-signed webhooks with backoff & DLQ.
package dispatcher

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/muhammaddani/hookrelay/internal/signing"
	"github.com/muhammaddani/hookrelay/internal/store"
)

// Config tunes worker concurrency, backoff timing, and SSRF enforcement.
type Config struct {
	Workers        int
	PollInterval   time.Duration
	RequestTimeout time.Duration
	BaseBackoff    time.Duration
	MaxBackoff     time.Duration
	AllowPrivate   bool
}

// RuntimeCounters exposes lock-free delivery metrics for Prometheus /metrics.
type RuntimeCounters struct {
	Delivered      atomic.Int64
	RetryScheduled atomic.Int64
	DeadLettered   atomic.Int64
	TotalAttempts  atomic.Int64
	TotalLatencyMs atomic.Int64
}

// Dispatcher coordinates background worker goroutines draining due webhook deliveries.
type Dispatcher struct {
	store    *store.Store
	cfg      Config
	client   *http.Client
	logger   *slog.Logger
	Counters RuntimeCounters

	notifyCh chan struct{}
}

// New constructs a Dispatcher with sensible production defaults.
func New(st *store.Store, cfg Config, logger *slog.Logger) *Dispatcher {
	if cfg.Workers <= 0 {
		cfg.Workers = 8
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 150 * time.Millisecond
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 10 * time.Second
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = 500 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 5 * time.Minute
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &Dispatcher{
		store:    st,
		cfg:      cfg,
		client:   &http.Client{Timeout: cfg.RequestTimeout},
		logger:   logger,
		notifyCh: make(chan struct{}, 1),
	}
}

// Wake nudges the dispatcher loop immediately after new events or DLQ replays are queued.
func (d *Dispatcher) Wake() {
	select {
	case d.notifyCh <- struct{}{}:
	default:
	}
}

// Run launches the worker pool and drains deliveries cleanly until ctx is canceled.
func (d *Dispatcher) Run(ctx context.Context) {
	jobs := make(chan store.Delivery, d.cfg.Workers*4)
	var wg sync.WaitGroup

	for i := 0; i < d.cfg.Workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for job := range jobs {
				d.DeliverOne(ctx, job)
			}
		}(i + 1)
	}

	ticker := time.NewTicker(d.cfg.PollInterval)
	defer ticker.Stop()

	drainBatch := func() {
		claimed, err := d.store.ClaimDueDeliveries(time.Now().UTC(), d.cfg.Workers*2)
		if err != nil {
			d.logger.Error("claim due deliveries failed", "error", err)
			return
		}
		for _, item := range claimed {
			select {
			case jobs <- item:
			case <-ctx.Done():
				return
			}
		}
	}

	for {
		drainBatch()
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return
		case <-d.notifyCh:
		case <-ticker.C:
		}
	}
}

// DeliverOne executes a single HMAC-signed HTTP delivery attempt and records retry/DLQ transition.
func (d *Dispatcher) DeliverOne(ctx context.Context, dlv store.Delivery) {
	d.Counters.TotalAttempts.Add(1)
	attempt := dlv.AttemptCount + 1

	if err := ValidateDestinationURL(dlv.EndpointURL, d.cfg.AllowPrivate); err != nil {
		d.Counters.DeadLettered.Add(1)
		_ = d.store.MarkAttemptOutcome(dlv.ID, store.StatusDeadLetter, attempt, 0, err.Error(), 0, time.Now().UTC())
		return
	}

	now := time.Now().UTC()
	ts := now.Unix()
	payloadBytes := []byte(dlv.Payload)
	sig := signing.Sign(dlv.EndpointSecret, ts, payloadBytes)
	traceparent := formatTraceparent(dlv.TraceID)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dlv.EndpointURL, bytes.NewReader(payloadBytes))
	if err != nil {
		d.handleFailure(dlv, attempt, 0, err.Error(), 0, 0)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "HookRelay/0.1")
	req.Header.Set(signing.HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(signing.HeaderSignature, sig)
	req.Header.Set(signing.HeaderDelivery, dlv.ID)
	req.Header.Set(signing.HeaderEventType, dlv.EventType)
	req.Header.Set(signing.HeaderTrace, traceparent)

	start := time.Now()
	resp, err := d.client.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	d.Counters.TotalLatencyMs.Add(latencyMs)

	if err != nil {
		d.handleFailure(dlv, attempt, 0, err.Error(), latencyMs, 0)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		d.Counters.Delivered.Add(1)
		_ = d.store.MarkAttemptOutcome(dlv.ID, store.StatusDelivered, attempt, resp.StatusCode, "", latencyMs, time.Now().UTC())
		d.logger.Info("webhook delivered", "delivery_id", dlv.ID, "status", resp.StatusCode, "latency_ms", latencyMs, "trace_id", dlv.TraceID)
		return
	}

	var retryAfterSec int
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if parsed, parseErr := strconv.Atoi(ra); parseErr == nil && parsed > 0 {
			retryAfterSec = parsed
		}
	}
	d.handleFailure(
		dlv,
		attempt,
		resp.StatusCode,
		fmt.Sprintf("HTTP %d from destination", resp.StatusCode),
		latencyMs,
		retryAfterSec,
	)
}

func (d *Dispatcher) handleFailure(
	dlv store.Delivery,
	attempt int,
	statusCode int,
	errMsg string,
	latencyMs int64,
	retryAfterSec int,
) {
	if attempt >= dlv.MaxAttempts {
		d.Counters.DeadLettered.Add(1)
		_ = d.store.MarkAttemptOutcome(dlv.ID, store.StatusDeadLetter, attempt, statusCode, errMsg, latencyMs, time.Now().UTC())
		d.logger.Warn("delivery moved to DLQ", "delivery_id", dlv.ID, "attempts", attempt, "error", errMsg)
		return
	}

	backoff := d.computeBackoff(attempt, retryAfterSec)
	nextAt := time.Now().UTC().Add(backoff)
	d.Counters.RetryScheduled.Add(1)
	_ = d.store.MarkAttemptOutcome(dlv.ID, store.StatusRetryScheduled, attempt, statusCode, errMsg, latencyMs, nextAt)
	d.logger.Info("delivery scheduled for retry", "delivery_id", dlv.ID, "attempt", attempt, "backoff", backoff.String())
}

func (d *Dispatcher) computeBackoff(attempt int, retryAfterSec int) time.Duration {
	if retryAfterSec > 0 {
		ra := time.Duration(retryAfterSec) * time.Second
		if ra > d.cfg.MaxBackoff {
			return d.cfg.MaxBackoff
		}
		return ra
	}
	exp := float64(d.cfg.BaseBackoff) * math.Pow(2, float64(attempt-1))
	if exp > float64(d.cfg.MaxBackoff) {
		exp = float64(d.cfg.MaxBackoff)
	}
	// Deterministic-safe jitter (0.75x .. 1.0x) to prevent thundering herd
	var b [1]byte
	_, _ = rand.Read(b[:])
	jitterFactor := 0.75 + (float64(b[0])/255.0)*0.25
	return time.Duration(exp * jitterFactor)
}

func formatTraceparent(traceID string) string {
	tid := traceID
	if len(tid) != 32 {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		tid = hex.EncodeToString(b)
	}
	span := make([]byte, 8)
	_, _ = rand.Read(span)
	return fmt.Sprintf("00-%s-%s-01", tid, hex.EncodeToString(span))
}
