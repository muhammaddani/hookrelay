package store_test

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/muhammaddani/hookrelay/internal/store"
	_ "modernc.org/sqlite"
)

const lease = time.Minute

var testKey = bytes.Repeat([]byte{7}, store.KeySize)

func open(t *testing.T, path string) *store.Store {
	t.Helper()
	st, err := store.Open(path, testKey)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// enqueue creates one due delivery for tenant.
func enqueue(t *testing.T, st *store.Store, tenant string) store.Delivery {
	t.Helper()
	if _, err := st.CreateEndpoint(store.Endpoint{
		TenantID: tenant, URL: "https://hooks.example.com", EventTypes: []string{"a.b"},
	}); err != nil {
		t.Fatalf("create endpoint: %v", err)
	}
	_, dlvs, _, err := st.IngestEvent(store.Event{TenantID: tenant, EventType: "a.b", Payload: "{}"})
	if err != nil || len(dlvs) != 1 {
		t.Fatalf("ingest event: %d deliveries, %v", len(dlvs), err)
	}
	return dlvs[0]
}

func claim(t *testing.T, st *store.Store, now time.Time, want int) []store.Delivery {
	t.Helper()
	got, err := st.ClaimDueDeliveries(now, 10, lease)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(got) != want {
		t.Fatalf("claimed %d deliveries, want %d", len(got), want)
	}
	return got
}

func only(t *testing.T, st *store.Store) store.Delivery {
	t.Helper()
	list, err := st.ListDeliveries("", "", 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("list deliveries: %d, %v", len(list), err)
	}
	return list[0]
}

func TestClaimIsExclusiveUntilLeaseExpires(t *testing.T) {
	st := open(t, ":memory:")
	enqueue(t, st, "acme")
	now := time.Now().Add(time.Second)

	if first := claim(t, st, now, 1); first[0].Recovered {
		t.Error("first claim reported as recovered")
	}
	claim(t, st, now.Add(lease-time.Second), 0)
	if again := claim(t, st, now.Add(lease+time.Second), 1); !again[0].Recovered {
		t.Error("expired claim not reported as recovered")
	}
}

func TestExpiredClaimCannotOverwriteNewerOne(t *testing.T) {
	st := open(t, ":memory:")
	enqueue(t, st, "acme")
	now := time.Now().Add(time.Second)
	stale := claim(t, st, now, 1)[0]
	fresh := claim(t, st, now.Add(2*lease), 1)[0]

	if held, err := st.RenewLease(&stale, now.Add(5*lease)); err != nil || held {
		t.Fatalf("stale renew: held=%v err=%v", held, err)
	}
	if err := st.ReleaseClaim(stale); err != nil {
		t.Fatal(err)
	}
	if held, err := st.MarkAttemptOutcome(stale, store.StatusDeadLetter, 1, 500, "x", 1, now); err != nil || held {
		t.Fatalf("stale outcome: held=%v err=%v", held, err)
	}
	if got := only(t, st); got.Status != store.StatusInFlight {
		t.Fatalf("stale claim changed status to %s", got.Status)
	}

	if held, err := st.MarkAttemptOutcome(fresh, store.StatusDelivered, 1, 200, "", 1, now); err != nil || !held {
		t.Fatalf("current outcome: held=%v err=%v", held, err)
	}
	if got := only(t, st); got.Status != store.StatusDelivered {
		t.Fatalf("status = %s, want DELIVERED", got.Status)
	}
	claim(t, st, now.Add(10*lease), 0)
}

func TestRenewedLeaseExtendsClaim(t *testing.T) {
	st := open(t, ":memory:")
	enqueue(t, st, "acme")
	now := time.Now().Add(time.Second)
	d := claim(t, st, now, 1)[0]

	if held, err := st.RenewLease(&d, now.Add(3*lease)); err != nil || !held {
		t.Fatalf("renew: held=%v err=%v", held, err)
	}
	claim(t, st, now.Add(2*lease), 0)
	if held, err := st.MarkAttemptOutcome(d, store.StatusDelivered, 1, 200, "", 1, now); err != nil || !held {
		t.Fatalf("outcome after renew: held=%v err=%v", held, err)
	}
}

func TestReleaseClaimRequeuesWithoutUsingAnAttempt(t *testing.T) {
	st := open(t, ":memory:")
	enqueue(t, st, "acme")
	if err := st.ReleaseClaim(claim(t, st, time.Now().Add(time.Second), 1)[0]); err != nil {
		t.Fatal(err)
	}
	if got := only(t, st); got.Status != store.StatusPending || got.AttemptCount != 0 {
		t.Fatalf("released delivery: %s, %d attempts", got.Status, got.AttemptCount)
	}
	claim(t, st, time.Now().Add(time.Second), 1)
}

// v0.1.0 left next_attempt_at in the past while a delivery was IN_FLIGHT.
func TestInFlightRowsFromV010AreRecovered(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v010.db")
	st := open(t, path)
	dlv := enqueue(t, st, "acme")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE deliveries SET status = 'IN_FLIGHT'; DROP TABLE api_keys`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	st = open(t, path)
	if got := claim(t, st, time.Now().Add(time.Second), 1)[0]; got.ID != dlv.ID || !got.Recovered {
		t.Fatalf("unexpected claim %+v", got)
	}
	if _, err := st.CreateAPIKey("acme"); err != nil {
		t.Fatalf("api_keys not created on upgrade: %v", err)
	}
}

func TestAPIKeyLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.db")
	st := open(t, path)
	key, err := st.CreateAPIKey("acme")
	if err != nil {
		t.Fatal(err)
	}
	if tenant, err := st.TenantForAPIKey(key.Key); err != nil || tenant != "acme" {
		t.Fatalf("lookup: %q, %v", tenant, err)
	}
	list, err := st.ListAPIKeys()
	if err != nil || len(list) != 1 || list[0].Key != "" || list[0].TenantID != "acme" {
		t.Fatalf("list: %+v, %v", list, err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var stored string
	if err := db.QueryRow(`SELECT id || tenant_id || key_hash FROM api_keys`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, key.Key) {
		t.Error("API key stored in plain text")
	}

	if err := st.RevokeAPIKey(key.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TenantForAPIKey(key.Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked key lookup: %v", err)
	}
	if err := st.RevokeAPIKey(key.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second revoke: %v", err)
	}
}
