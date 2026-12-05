// Package ratelimit implements a thread-safe per-tenant sliding-window rate limiter.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

// Limiter enforces per-tenant ingestion quotas over a configurable sliding window.
type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
	nowFn  func() time.Time
}

// New constructs a Limiter allowing limit requests per window per tenant.
func New(limit int, window time.Duration) *Limiter {
	if limit <= 0 {
		limit = 120
	}
	if window <= 0 {
		window = time.Minute
	}
	return &Limiter{
		limit:  limit,
		window: window,
		hits:   make(map[string][]time.Time),
		nowFn:  time.Now,
	}
}

// Allow checks and records a request for tenantID, returning (allowed, remaining, retryAfterSeconds).
func (l *Limiter) Allow(tenantID string) (bool, int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	cutoff := now.Add(-l.window)
	prev := l.hits[tenantID]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}

	if len(kept) >= l.limit {
		l.hits[tenantID] = kept
		oldest := kept[0]
		retryAfter := int(math.Ceil(l.window.Seconds() - now.Sub(oldest).Seconds()))
		if retryAfter < 1 {
			retryAfter = 1
		}
		return false, 0, retryAfter
	}

	kept = append(kept, now)
	l.hits[tenantID] = kept
	return true, l.limit - len(kept), 0
}
