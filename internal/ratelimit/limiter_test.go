package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clock is a limiter's time source that only moves when told to.
type clock struct{ now time.Time }

func limiterAt(limit int, window time.Duration) (*Limiter, *clock) {
	c := &clock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	l := New(limit, window)
	l.nowFn = func() time.Time { return c.now }
	return l, c
}

func check(t *testing.T, l *Limiter, tenant string, allowed bool, remaining, retryAfter int) {
	t.Helper()
	a, rem, retry := l.Allow(tenant)
	if a != allowed || rem != remaining || retry != retryAfter {
		t.Fatalf("Allow(%s) = %v, %d, %d; want %v, %d, %d", tenant, a, rem, retry, allowed, remaining, retryAfter)
	}
}

func TestWindowSlides(t *testing.T) {
	l, c := limiterAt(2, time.Minute)
	check(t, l, "acme", true, 1, 0)
	c.now = c.now.Add(40 * time.Second)
	check(t, l, "acme", true, 0, 0)
	check(t, l, "acme", false, 0, 20)

	// Only the first request has left the window, so only one slot is free. A counter that is
	// reset every minute would allow two.
	c.now = c.now.Add(20 * time.Second)
	check(t, l, "acme", true, 0, 0)
	check(t, l, "acme", false, 0, 40)
}

func TestRetryAfterIsLongEnough(t *testing.T) {
	l, c := limiterAt(1, time.Minute)
	check(t, l, "acme", true, 0, 0)
	c.now = c.now.Add(58*time.Second + 500*time.Millisecond)
	check(t, l, "acme", false, 0, 2) // rounded up, or the retry would come too early
	c.now = c.now.Add(1400 * time.Millisecond)
	check(t, l, "acme", false, 0, 1)
	c.now = c.now.Add(time.Second)
	check(t, l, "acme", true, 0, 0)
}

func TestRejectedRequestsDoNotExtendTheWait(t *testing.T) {
	l, c := limiterAt(1, time.Minute)
	check(t, l, "acme", true, 0, 0)
	for range 59 {
		c.now = c.now.Add(time.Second)
		if allowed, _, _ := l.Allow("acme"); allowed {
			t.Fatal("allowed inside the window")
		}
	}
	c.now = c.now.Add(time.Second)
	check(t, l, "acme", true, 0, 0)
}

func TestTenantsHaveSeparateQuotas(t *testing.T) {
	l, _ := limiterAt(1, time.Minute)
	check(t, l, "acme", true, 0, 0)
	check(t, l, "acme", false, 0, 60)
	check(t, l, "globex", true, 0, 0)
}

func TestConcurrentRequestsShareOneQuota(t *testing.T) {
	const limit, requests = 50, 400
	l, _ := limiterAt(limit, time.Minute)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _, _ := l.Allow("acme"); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != limit {
		t.Fatalf("allowed %d requests, want %d", got, limit)
	}
}
